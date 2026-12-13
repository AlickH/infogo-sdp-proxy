import Foundation
import Network
import CryptoKit
import Security

// MARK: - 配置与安全策略

/// Clash / mihomo 兼容外部控制 API（`external-controller`）配置。
///
/// 安全红线：绑定地址非回环（非 `127.0.0.1` / `::1` / `localhost`）且 `secret` 为空时，
/// 强制拒绝非回环监听并回退至 `127.0.0.1`，绝不暴露无鉴权控制面。
struct ExternalControllerSettings: Equatable, Sendable {
    var bindHost: String = "127.0.0.1"
    var port: UInt16 = 0
    var secret: String = ""
    var webDashboard: Bool = false
    var tlsEnabled: Bool = false

    var enabled: Bool { port > 0 }
    var isLoopback: Bool { Self.isLoopbackHost(bindHost) }

    static func isLoopbackHost(_ raw: String) -> Bool {
        let h = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        return h == "127.0.0.1" || h == "::1" || h == "localhost"
    }

    static func parse(address: String?, secret: String?, webDashboard: Bool = false, tlsEnabled: Bool = false)
        -> (settings: ExternalControllerSettings, issues: [String])
    {
        var settings = ExternalControllerSettings()
        var issues: [String] = []
        let trimmedSecret = (secret ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        settings.secret = trimmedSecret
        settings.webDashboard = webDashboard
        settings.tlsEnabled = tlsEnabled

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

    // MARK: - MITM / Capture / Rewrite / Script / PCAP（MCP 与外部控制面扩展）
    func getMITMStatus() -> [String: Any]?
    func getMITMTransactions(query: [String: String]) -> [String: Any]?
    func getMITMTransactionDetail(id: String, query: [String: String]) -> (status: Int, body: [String: Any])
    func startMITMCapture(body: [String: Any]) -> (status: Int, body: [String: Any])
    func stopMITMCapture() -> (status: Int, body: [String: Any])
    func listMITMSessions() -> [String: Any]?
    func listMITMSessionRecords(sessionName: String, query: [String: String]) -> (status: Int, body: [String: Any])
    func getMITMSessionRecordDetail(sessionName: String, seq: Int, query: [String: String]) -> (status: Int, body: [String: Any])
    func listMITMRewrites() -> [String: Any]?
    func createMITMRewrite(body: [String: Any]) -> (status: Int, body: [String: Any])
    func updateMITMRewrite(id: String, body: [String: Any]) -> (status: Int, body: [String: Any])
    func deleteMITMRewrite(id: String) -> (status: Int, error: String?)
    func listMITMBreakpointRules() -> [String: Any]?
    func createMITMBreakpointRule(body: [String: Any]) -> (status: Int, body: [String: Any])
    func deleteMITMBreakpointRule(id: String) -> (status: Int, error: String?)
    func getMITMBreakpoints() -> [String: Any]?
    func resolveMITMBreakpoint(id: String, body: [String: Any]) -> (status: Int, body: [String: Any])
    func getMITMScripts() -> [String: Any]?
    func patchMITMScripts(body: [String: Any]) -> (status: Int, body: [String: Any])
    func getPcapStatus() -> [String: Any]?
    func startPcap(body: [String: Any]) -> (status: Int, body: [String: Any])
    func stopPcap() -> (status: Int, body: [String: Any])
    func listPcapFiles() -> [String: Any]?
}

extension ExternalControllerBackend {
    func getMITMStatus() -> [String: Any]? { nil }
    func getMITMTransactions(query: [String: String]) -> [String: Any]? { nil }
    func getMITMTransactionDetail(id: String, query: [String: String]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM control not implemented"])
    }
    func startMITMCapture(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM capture control not implemented"])
    }
    func stopMITMCapture() -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM capture control not implemented"])
    }
    func listMITMSessions() -> [String: Any]? { nil }
    func listMITMSessionRecords(sessionName: String, query: [String: String]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM sessions not implemented"])
    }
    func getMITMSessionRecordDetail(sessionName: String, seq: Int, query: [String: String]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM session detail not implemented"])
    }
    func listMITMRewrites() -> [String: Any]? { nil }
    func createMITMRewrite(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM rewrite control not implemented"])
    }
    func updateMITMRewrite(id: String, body: [String: Any]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM rewrite control not implemented"])
    }
    func deleteMITMRewrite(id: String) -> (status: Int, error: String?) {
        (501, "MITM rewrite control not implemented")
    }
    func listMITMBreakpointRules() -> [String: Any]? { nil }
    func createMITMBreakpointRule(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM breakpoint control not implemented"])
    }
    func deleteMITMBreakpointRule(id: String) -> (status: Int, error: String?) {
        (501, "MITM breakpoint control not implemented")
    }
    func getMITMBreakpoints() -> [String: Any]? { nil }
    func resolveMITMBreakpoint(id: String, body: [String: Any]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM breakpoint control not implemented"])
    }
    func getMITMScripts() -> [String: Any]? { nil }
    func patchMITMScripts(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "MITM script control not implemented"])
    }
    func getPcapStatus() -> [String: Any]? { nil }
    func startPcap(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        (501, ["message": "PCAP control not implemented"])
    }
    func stopPcap() -> (status: Int, body: [String: Any]) {
        (501, ["message": "PCAP control not implemented"])
    }
    func listPcapFiles() -> [String: Any]? { nil }
}

// MARK: - HTTP/1.1 & WebSocket 路由（纯逻辑，可直接单测）

struct ExternalHTTPRequest: Sendable {
    let method: String
    let path: String
    let queryItems: [String: String]
    let headers: [String: String] // 小写键
    let body: Data
    let isLoopbackClient: Bool

    var isWebSocketUpgrade: Bool {
        (headers["upgrade"]?.lowercased() == "websocket")
            && (headers["sec-websocket-key"] != nil)
    }

    static func parse(_ raw: Data, isLoopbackClient: Bool = true) -> ExternalHTTPRequest? {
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
            body: body,
            isLoopbackClient: isLoopbackClient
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

    static func html(_ status: Int, _ body: String) -> ExternalHTTPResponse {
        ExternalHTTPResponse(
            status: status,
            reason: Self.reasonPhrase(status),
            contentType: "text/html; charset=utf-8",
            body: Data(body.utf8),
            extraHeaders: [("Cache-Control", "no-store")]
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
        case 201: return "Created"
        case 204: return "No Content"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 405: return "Method Not Allowed"
        case 500: return "Internal Server Error"
        case 501: return "Not Implemented"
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
    private var webDashboard: Bool
    private weak var backend: ExternalControllerBackend?

    static let wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    init(secret: String, webDashboard: Bool = false, backend: ExternalControllerBackend?) {
        self.secret = secret
        self.webDashboard = webDashboard
        self.backend = backend
    }

    func update(secret: String, webDashboard: Bool = false, backend: ExternalControllerBackend?) {
        lock.lock()
        self.secret = secret
        self.webDashboard = webDashboard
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

        let path = req.path.hasSuffix("/") && req.path.count > 1
            ? String(req.path.dropLast())
            : req.path

        // 内置 Web 控制台（静态壳，不含敏感数据；页面内所有 API 请求均走 Bearer 鉴权）
        if req.method == "GET", (path == "/" || path == "/ui" || path == "/dashboard") {
            lock.lock()
            let dashboardOn = webDashboard
            lock.unlock()
            if dashboardOn {
                completion(.http(.html(200, ExternalControllerDashboard.html)))
                return
            }
        }

        guard isAuthorized(req) else {
            completion(.http(.json(401, ["message": "Unauthorized"])))
            return
        }

        lock.lock()
        let backend = self.backend
        lock.unlock()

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
                let isUDP = (req.queryItems["udp"]?.lowercased() == "true")
                    || (req.queryItems["type"]?.lowercased() == "udp")
                let url: String
                if isUDP {
                    let udpTarget = req.queryItems["url"] ?? ""
                    url = udpTarget.hasPrefix("udp://") ? udpTarget : "udp://\(udpTarget)"
                } else {
                    url = req.queryItems["url"] ?? "http://www.gstatic.com/generate_204"
                }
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

        // /mitm/* 与 /pcap/*（写接口默认仅允许回环来源）
        if path.hasPrefix("/mitm/") || path.hasPrefix("/pcap/") {
            let isWrite = (req.method == "POST" || req.method == "PATCH" || req.method == "DELETE" || req.method == "PUT")
            if isWrite && !req.isLoopbackClient {
                completion(.http(.json(403, ["message": "Write operations on /mitm/* and /pcap/* require loopback client"])))
                return
            }
            if let response = handleMITMAndPcap(req, path: path, backend: backend) {
                completion(.http(response))
                return
            }
        }

        completion(.http(.json(404, ["message": "Not Found"])))
    }

    private func decodeOptionalJSONBody(_ data: Data) -> [String: Any]? {
        if data.isEmpty { return [:] }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private func handleMITMAndPcap(_ req: ExternalHTTPRequest,
                                   path: String,
                                   backend: ExternalControllerBackend) -> ExternalHTTPResponse? {
        // 4.1 状态与 L7 内存事务
        if path == "/mitm/status" {
            guard req.method == "GET" else { return .json(405, ["message": "Method Not Allowed"]) }
            guard let status = backend.getMITMStatus() else {
                return .json(501, ["message": "MITM control not implemented"])
            }
            return .json(200, status)
        }

        if path == "/mitm/transactions" {
            guard req.method == "GET" else { return .json(405, ["message": "Method Not Allowed"]) }
            guard let list = backend.getMITMTransactions(query: req.queryItems) else {
                return .json(501, ["message": "MITM transactions not implemented"])
            }
            return .json(200, list)
        }

        if path.hasPrefix("/mitm/transactions/") {
            guard req.method == "GET" else { return .json(405, ["message": "Method Not Allowed"]) }
            let rawID = String(path.dropFirst("/mitm/transactions/".count))
            let id = rawID.removingPercentEncoding ?? rawID
            let res = backend.getMITMTransactionDetail(id: id, query: req.queryItems)
            return .json(res.status, res.body)
        }

        // 4.2 L7 落盘抓包会话
        if path == "/mitm/capture/start" {
            guard req.method == "POST" else { return .json(405, ["message": "Method Not Allowed"]) }
            guard let obj = decodeOptionalJSONBody(req.body) else {
                return .json(400, ["message": "Invalid JSON body"])
            }
            let res = backend.startMITMCapture(body: obj)
            return .json(res.status, res.body)
        }

        if path == "/mitm/capture/stop" {
            guard req.method == "POST" else { return .json(405, ["message": "Method Not Allowed"]) }
            let res = backend.stopMITMCapture()
            return .json(res.status, res.body)
        }

        if path == "/mitm/sessions" {
            guard req.method == "GET" else { return .json(405, ["message": "Method Not Allowed"]) }
            guard let list = backend.listMITMSessions() else {
                return .json(501, ["message": "MITM sessions not implemented"])
            }
            return .json(200, list)
        }

        if path.hasPrefix("/mitm/sessions/") {
            guard req.method == "GET" else { return .json(405, ["message": "Method Not Allowed"]) }
            let sub = String(path.dropFirst("/mitm/sessions/".count))
            let parts = sub.split(separator: "/").map { String($0).removingPercentEncoding ?? String($0) }
            // /mitm/sessions/:name/records
            if parts.count == 2, parts[1] == "records" {
                let res = backend.listMITMSessionRecords(sessionName: parts[0], query: req.queryItems)
                return .json(res.status, res.body)
            }
            // /mitm/sessions/:name/records/:seq
            if parts.count == 3, parts[1] == "records" {
                guard let seq = Int(parts[2]), seq > 0 else {
                    return .json(400, ["message": "Invalid record sequence"])
                }
                let res = backend.getMITMSessionRecordDetail(sessionName: parts[0], seq: seq, query: req.queryItems)
                return .json(res.status, res.body)
            }
            return .json(404, ["message": "Not Found"])
        }

        // 4.3 改写规则与脚本控制
        if path == "/mitm/rewrites" {
            if req.method == "GET" {
                guard let list = backend.listMITMRewrites() else {
                    return .json(501, ["message": "MITM rewrites not implemented"])
                }
                return .json(200, list)
            }
            if req.method == "POST" {
                guard let obj = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] else {
                    return .json(400, ["message": "Invalid JSON body"])
                }
                let res = backend.createMITMRewrite(body: obj)
                return .json(res.status, res.body)
            }
            return .json(405, ["message": "Method Not Allowed"])
        }

        if path.hasPrefix("/mitm/rewrites/") {
            let rawID = String(path.dropFirst("/mitm/rewrites/".count))
            let id = rawID.removingPercentEncoding ?? rawID
            if req.method == "PATCH" {
                guard let obj = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] else {
                    return .json(400, ["message": "Invalid JSON body"])
                }
                let res = backend.updateMITMRewrite(id: id, body: obj)
                return .json(res.status, res.body)
            }
            if req.method == "DELETE" {
                let res = backend.deleteMITMRewrite(id: id)
                if let err = res.error {
                    return .json(res.status, ["message": err])
                }
                return .empty(res.status)
            }
            return .json(405, ["message": "Method Not Allowed"])
        }

        if path == "/mitm/breakpoint-rules" {
            if req.method == "GET" {
                guard let list = backend.listMITMBreakpointRules() else {
                    return .json(501, ["message": "MITM breakpoint rules not implemented"])
                }
                return .json(200, list)
            }
            if req.method == "POST" {
                guard let obj = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] else {
                    return .json(400, ["message": "Invalid JSON body"])
                }
                let res = backend.createMITMBreakpointRule(body: obj)
                return .json(res.status, res.body)
            }
            return .json(405, ["message": "Method Not Allowed"])
        }

        if path.hasPrefix("/mitm/breakpoint-rules/") {
            let rawID = String(path.dropFirst("/mitm/breakpoint-rules/".count))
            let id = rawID.removingPercentEncoding ?? rawID
            if req.method == "DELETE" {
                let res = backend.deleteMITMBreakpointRule(id: id)
                if let err = res.error {
                    return .json(res.status, ["message": err])
                }
                return .empty(res.status)
            }
            return .json(405, ["message": "Method Not Allowed"])
        }

        if path == "/mitm/breakpoints" && req.method == "GET" {
            guard let list = backend.getMITMBreakpoints() else {
                return .json(501, ["message": "MITM breakpoints not implemented"])
            }
            return .json(200, list)
        }

        if path.hasPrefix("/mitm/breakpoints/") {
            guard req.method == "POST" else { return .json(405, ["message": "Method Not Allowed"]) }
            let rawID = String(path.dropFirst("/mitm/breakpoints/".count))
            let id = rawID.removingPercentEncoding ?? rawID
            guard let obj = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] else {
                return .json(400, ["message": "Invalid JSON body"])
            }
            let res = backend.resolveMITMBreakpoint(id: id, body: obj)
            return .json(res.status, res.body)
        }

        if path == "/mitm/scripts" {
            if req.method == "GET" {
                guard let scripts = backend.getMITMScripts() else {
                    return .json(501, ["message": "MITM scripts not implemented"])
                }
                return .json(200, scripts)
            }
            if req.method == "PATCH" {
                guard let obj = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] else {
                    return .json(400, ["message": "Invalid JSON body"])
                }
                let res = backend.patchMITMScripts(body: obj)
                return .json(res.status, res.body)
            }
            return .json(405, ["message": "Method Not Allowed"])
        }

        // 4.4 L3 原始数据包抓取（PCAP）
        if path == "/pcap/status" {
            guard req.method == "GET" else { return .json(405, ["message": "Method Not Allowed"]) }
            guard let status = backend.getPcapStatus() else {
                return .json(501, ["message": "PCAP control not implemented"])
            }
            return .json(200, status)
        }

        if path == "/pcap/start" {
            guard req.method == "POST" else { return .json(405, ["message": "Method Not Allowed"]) }
            guard let obj = decodeOptionalJSONBody(req.body) else {
                return .json(400, ["message": "Invalid JSON body"])
            }
            let res = backend.startPcap(body: obj)
            return .json(res.status, res.body)
        }

        if path == "/pcap/stop" {
            guard req.method == "POST" else { return .json(405, ["message": "Method Not Allowed"]) }
            let res = backend.stopPcap()
            return .json(res.status, res.body)
        }

        if path == "/pcap/files" {
            guard req.method == "GET" else { return .json(405, ["message": "Method Not Allowed"]) }
            guard let files = backend.listPcapFiles() else {
                return .json(501, ["message": "PCAP control not implemented"])
            }
            return .json(200, files)
        }

        return nil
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

    private var tlsIdentityProvider: (@Sendable (_ bindHost: String) -> SecIdentity?)?

    func configure(address: String?,
                   secret: String?,
                   webDashboard: Bool = false,
                   tlsEnabled: Bool = false,
                   tlsIdentityProvider: (@Sendable (_ bindHost: String) -> SecIdentity?)? = nil,
                   backend: ExternalControllerBackend?) {
        let parsed = ExternalControllerSettings.parse(
            address: address,
            secret: secret,
            webDashboard: webDashboard,
            tlsEnabled: tlsEnabled
        )
        for issue in parsed.issues {
            Diag.log("controller", issue)
        }
        let next = parsed.settings
        lock.lock()
        let listenerChanged = (next.bindHost != settings.bindHost)
            || (next.port != settings.port)
            || (next.tlsEnabled != settings.tlsEnabled)
        let wasRunning = listener != nil
        settings = next
        self.backend = backend
        if let tlsIdentityProvider {
            self.tlsIdentityProvider = tlsIdentityProvider
        }
        lock.unlock()

        router.update(secret: next.secret, webDashboard: next.webDashboard, backend: backend)

        if !next.enabled {
            if wasRunning { stop() }
            return
        }
        if listenerChanged || !wasRunning {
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

    /// 当 MITM CA 重新生成时强制重启 HTTPS 监听以换用新证书。
    func reloadTLSListenerIfNeeded() {
        lock.lock()
        let cfg = settings
        let running = listener != nil
        lock.unlock()
        guard running, cfg.enabled, cfg.tlsEnabled else { return }
        stop()
        startListener(cfg)
    }

    private func startListener(_ cfg: ExternalControllerSettings) {
        guard let port = NWEndpoint.Port(rawValue: cfg.port) else {
            Diag.log("controller", "外部控制面端口无效：\(cfg.port)")
            return
        }
        var activeTLS = false
        let params: NWParameters
        if cfg.tlsEnabled {
            lock.lock()
            let provider = tlsIdentityProvider
            lock.unlock()
            if let identity = provider?(cfg.bindHost),
               let secIdentity = sec_identity_create(identity) {
                let tls = NWProtocolTLS.Options()
                sec_protocol_options_set_local_identity(tls.securityProtocolOptions, secIdentity)
                params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
                activeTLS = true
            } else {
                Diag.log("controller", "外部控制面启用 HTTPS 失败（未就绪或缺少 MITM 根证书），已回退明文 HTTP")
                params = NWParameters.tcp
            }
        } else {
            params = NWParameters.tcp
        }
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
        let scheme = activeTLS ? "https" : "http"
        Diag.log("controller", "外部控制面监听 \(scheme)://\(cfg.bindHost):\(cfg.port)"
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
        let isLoopback = Self.isLoopbackEndpoint(conn.currentPath?.remoteEndpoint ?? conn.endpoint)
        guard let req = ExternalHTTPRequest.parse(raw, isLoopbackClient: isLoopback) else {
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

// MARK: - 内置 Web 控制台（单文件零外链）

private enum ExternalControllerDashboard {
    static let html = #"""
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Flame Web 控制台</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--border:#e5e7eb;--text:#111827;--muted:#6b7280;--accent:#2563eb;--ok:#16a34a;--warn:#d97706;--err:#dc2626;--chip:#f3f4f6}
@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#181b22;--border:#2a2f3a;--text:#f3f4f6;--muted:#9ca3af;--accent:#3b82f6;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444;--chip:#232834}}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC",sans-serif;background:var(--bg);color:var(--text);font-size:13px}
header{position:sticky;top:0;z-index:10;background:var(--card);border-bottom:1px solid var(--border);padding:10px 18px;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.brand{font-weight:700;font-size:15px;display:flex;align-items:center;gap:8px}.ver{font-size:11px;color:var(--muted);background:var(--chip);padding:2px 7px;border-radius:99px}
.modes{display:flex;background:var(--chip);border-radius:8px;padding:2px;gap:2px}
.modes button{border:0;background:transparent;color:var(--muted);padding:5px 11px;border-radius:6px;cursor:pointer;font-size:12px;font-weight:500}
.modes button.active{background:var(--accent);color:#fff}
.stats{margin-left:auto;display:flex;gap:14px;align-items:center;font-variant-numeric:tabular-nums}
.stat{font-size:12px;color:var(--muted)}.stat b{color:var(--text);font-weight:600}
.btn{border:1px solid var(--border);background:var(--card);color:var(--text);padding:5px 10px;border-radius:6px;cursor:pointer;font-size:12px}
.btn:hover{border-color:var(--accent);color:var(--accent)}.btn.danger:hover{border-color:var(--err);color:var(--err)}
nav{display:flex;gap:4px;padding:10px 18px 0;border-bottom:1px solid var(--border);background:var(--card)}
nav button{border:0;background:transparent;color:var(--muted);padding:8px 14px;cursor:pointer;font-size:13px;border-bottom:2px solid transparent;font-weight:500}
nav button.active{color:var(--accent);border-bottom-color:var(--accent)}
main{max-width:1200px;margin:0 auto;padding:16px 18px}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px;margin-bottom:14px}
.group-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;gap:8px}
.group-title{font-weight:600;font-size:14px}.tag{font-size:11px;color:var(--muted);background:var(--chip);padding:2px 7px;border-radius:6px;margin-left:6px}
.nodes{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:8px}
.node{border:1px solid var(--border);border-radius:8px;padding:9px 11px;cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:6px;background:var(--bg);transition:.12s}
.node:hover{border-color:var(--accent)}.node.now{border-color:var(--accent);background:color-mix(in srgb,var(--accent) 12%,var(--card))}
.node-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:500}
.delay{font-size:11px;font-variant-numeric:tabular-nums;color:var(--muted);flex-shrink:0}
.delay.ok{color:var(--ok)}.delay.warn{color:var(--warn)}.delay.err{color:var(--err)}
.toolbar{display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
input[type=text],input[type=password]{border:1px solid var(--border);background:var(--card);color:var(--text);padding:6px 10px;border-radius:6px;font-size:12px;min-width:220px}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:280px}
th{color:var(--muted);font-weight:600;font-size:11px}
.logs{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px;height:62vh;overflow:auto;white-space:pre-wrap;word-break:break-all}
.log-err{color:var(--err)}.log-warn{color:var(--warn)}.log-info{color:var(--text)}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.45);display:none;align-items:center;justify-content:center;z-index:50}
.modal.show{display:flex}.modal-box{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:20px;width:360px;max-width:92vw}
.modal-box h3{margin:0 0 8px;font-size:15px}.modal-box p{margin:0 0 12px;color:var(--muted);font-size:12px}
.empty{text-align:center;color:var(--muted);padding:32px 0}
</style>
</head>
<body>
<header>
  <div class="brand">🔥 Flame 控制台 <span class="ver" id="ver">连接中…</span></div>
  <div class="modes" id="modes">
    <button data-mode="rule">规则</button>
    <button data-mode="global">全局</button>
    <button data-mode="direct">直连</button>
  </div>
  <div class="stats">
    <span class="stat">↑ <b id="up">0 B/s</b></span>
    <span class="stat">↓ <b id="down">0 B/s</b></span>
    <span class="stat">连接 <b id="connCount">0</b></span>
    <button class="btn" id="authBtn">密钥</button>
  </div>
</header>
<nav id="tabs">
  <button class="active" data-tab="proxies">策略组</button>
  <button data-tab="connections">连接</button>
  <button data-tab="rules">规则</button>
  <button data-tab="logs">日志</button>
</nav>
<main id="app"><div class="empty">正在加载…</div></main>
<div class="modal" id="authModal">
  <div class="modal-box">
    <h3>API 访问密钥</h3>
    <p>请输入配置中的 HTTP API 密钥（Bearer Token）。未设置密钥时可留空。</p>
    <input type="password" id="secretInput" placeholder="输入密钥" style="width:100%;margin-bottom:12px">
    <div style="display:flex;justify-content:flex-end;gap:8px">
      <button class="btn" id="authCancel">取消</button>
      <button class="btn" style="background:var(--accent);color:#fff;border-color:var(--accent)" id="authSave">保存并连接</button>
    </div>
  </div>
</div>
<script>
const S={tab:'proxies',secret:localStorage.getItem('flame_api_secret')||'',proxies:{},rules:[],conns:[],logs:[],logsPaused:false,filter:'',wsTraffic:null,wsLogs:null};
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtB=n=>{n=+n||0;if(n<1024)return n+' B';if(n<1048576)return(n/1024).toFixed(1)+' KB';if(n<1073741824)return(n/1048576).toFixed(2)+' MB';return(n/1073741824).toFixed(2)+' GB'};
async function api(p,opt={}){
  const headers=Object.assign({'Content-Type':'application/json'},opt.headers||{});
  if(S.secret)headers['Authorization']='Bearer '+S.secret;
  const r=await fetch(p,Object.assign({},opt,{headers}));
  if(r.status===401){openAuth();throw new Error('Unauthorized')}
  if(r.status===204)return null;
  const t=await r.text();try{return JSON.parse(t)}catch{return t}
}
function openAuth(){$('#secretInput').value=S.secret;$('#authModal').classList.add('show');$('#secretInput').focus()}
function closeAuth(){$('#authModal').classList.remove('show')}
$('#authBtn').onclick=openAuth;$('#authCancel').onclick=closeAuth;
$('#authSave').onclick=()=>{S.secret=$('#secretInput').value.trim();localStorage.setItem('flame_api_secret',S.secret);closeAuth();boot()};
$('#modes').onclick=async e=>{const m=e.target.dataset.mode;if(!m)return;try{await api('/configs',{method:'PATCH',body:JSON.stringify({mode:m})});setModeUI(m)}catch{}};
function setModeUI(m){document.querySelectorAll('#modes button').forEach(b=>b.classList.toggle('active',b.dataset.mode===String(m||'').toLowerCase()))}
$('#tabs').onclick=e=>{const t=e.target.dataset.tab;if(!t)return;S.tab=t;S.filter='';document.querySelectorAll('#tabs button').forEach(b=>b.classList.toggle('active',b.dataset.tab===t));refreshTab()};
async function refreshTab(){
  if(S.tab==='proxies'){const d=await api('/proxies').catch(()=>null);if(d){S.proxies=d.proxies||{};render()}}
  else if(S.tab==='connections'){const d=await api('/connections').catch(()=>null);if(d){S.conns=d.connections||[];$('#connCount').textContent=S.conns.length;render()}}
  else if(S.tab==='rules'){const d=await api('/rules').catch(()=>null);if(d){S.rules=d.rules||[];render()}}
  else render();
}
function delayCls(ms){return ms<=0?'err':ms<200?'ok':ms<600?'warn':'err'}
function lastDelay(p){const h=p&&p.history;return h&&h.length?h[h.length-1].delay:null}
function render(){
  const app=$('#app');
  if(S.tab==='proxies'){
    const groups=Object.values(S.proxies).filter(p=>Array.isArray(p.all)&&p.all.length);
    if(!groups.length){app.innerHTML='<div class="empty">暂无策略组</div>';return}
    app.innerHTML=groups.map(g=>`<div class="card"><div class="group-head"><div><span class="group-title">${esc(g.name)}</span><span class="tag">${esc(g.type)}</span><span class="tag">当前：${esc(g.now||'-')}</span></div><button class="btn" onclick="probeGroup('${encodeURIComponent(g.name)}')">测速</button></div><div class="nodes">${g.all.map(n=>{const np=S.proxies[n];const d=lastDelay(np);const dt=d===null?'--':(d>0?d+' ms':'超时');return`<div class="node ${g.now===n?'now':''}" onclick="pick('${encodeURIComponent(g.name)}','${encodeURIComponent(n)}')"><span class="node-name" title="${esc(n)}">${esc(n)}</span><span class="delay ${d===null?'':delayCls(d)}">${dt}</span></div>`}).join('')}</div></div>`).join('');
  }else if(S.tab==='connections'){
    const q=S.filter.toLowerCase();
    const rows=S.conns.filter(c=>!q||JSON.stringify(c).toLowerCase().includes(q));
    app.innerHTML=`<div class="card"><div class="toolbar"><input type="text" placeholder="搜索主机 / 规则 / 策略…" value="${esc(S.filter)}" oninput="S.filter=this.value;render()"><button class="btn" onclick="refreshTab()">刷新</button><button class="btn danger" onclick="closeAll()">断开全部连接</button><span class="stat" style="margin-left:auto">共 <b>${rows.length}</b> 条</span></div><div style="overflow:auto"><table><thead><tr><th>目标</th><th>协议</th><th>策略</th><th>规则</th><th>上传 / 下载</th><th>操作</th></tr></thead><tbody>${rows.map(c=>{const m=c.metadata||{};const host=(m.host||m.destinationIP||'-')+(m.destinationPort?':'+m.destinationPort:'');return`<tr><td title="${esc(host)}">${esc(host)}</td><td>${esc((m.network||'').toUpperCase())}</td><td>${esc((c.chains||[]).join(' → '))}</td><td title="${esc(c.rule||'')}">${esc(c.rule||'-')}</td><td>${fmtB(c.upload)} / ${fmtB(c.download)}</td><td><button class="btn danger" onclick="closeOne('${encodeURIComponent(c.id)}')">断开</button></td></tr>`}).join('')||'<tr><td colspan="6" class="empty">暂无活跃连接</td></tr>'}</tbody></table></div></div>`;
  }else if(S.tab==='rules'){
    const q=S.filter.toLowerCase();
    const rows=S.rules.filter(r=>!q||(r.payload+' '+r.type+' '+r.proxy).toLowerCase().includes(q));
    app.innerHTML=`<div class="card"><div class="toolbar"><input type="text" placeholder="搜索规则类型 / 内容 / 策略…" value="${esc(S.filter)}" oninput="S.filter=this.value;render()"><span class="stat" style="margin-left:auto">共 <b>${rows.length}</b> 条</span></div><div style="overflow:auto"><table><thead><tr><th>#</th><th>类型</th><th>内容</th><th>策略</th></tr></thead><tbody>${rows.slice(0,500).map((r,i)=>`<tr><td>${i+1}</td><td>${esc(r.type)}</td><td title="${esc(r.payload)}">${esc(r.payload||'-')}</td><td>${esc(r.proxy)}</td></tr>`).join('')||'<tr><td colspan="4" class="empty">暂无规则</td></tr>'}</tbody></table></div></div>`;
  }else if(S.tab==='logs'){
    app.innerHTML=`<div class="card"><div class="toolbar"><button class="btn" onclick="S.logsPaused=!S.logsPaused;render()">${S.logsPaused?'继续':'暂停'}</button><button class="btn" onclick="S.logs=[];render()">清空</button><span class="stat" style="margin-left:auto">保留最近 <b>${S.logs.length}</b> 条</span></div><div class="logs" id="logBox">${S.logs.map(l=>`<div class="log-${l.type==='error'?'err':l.type==='warning'?'warn':'info'}">[${esc((l.type||'info').toUpperCase())}] ${esc(l.payload)}</div>`).join('')||'<div class="empty">等待实时日志…</div>'}</div></div>`;
    const box=$('#logBox');if(box&&!S.logsPaused)box.scrollTop=box.scrollHeight;
  }
}
window.pick=async(g,n)=>{try{await api('/proxies/'+g,{method:'PUT',body:JSON.stringify({name:decodeURIComponent(n)})});refreshTab()}catch{}};
window.probeGroup=async g=>{const name=decodeURIComponent(g);const grp=S.proxies[name];if(!grp||!grp.all)return;await Promise.all(grp.all.slice(0,30).map(n=>api('/proxies/'+encodeURIComponent(n)+'/delay?timeout=4000').catch(()=>null)));refreshTab()};
window.closeOne=async id=>{try{await api('/connections/'+id,{method:'DELETE'});refreshTab()}catch{}};
window.closeAll=async()=>{try{await api('/connections',{method:'DELETE'});refreshTab()}catch{}};
function connectWS(){
  if(S.wsTraffic)try{S.wsTraffic.close()}catch{}
  if(S.wsLogs)try{S.wsLogs.close()}catch{}
  const proto=location.protocol==='https:'?'wss:':'ws:';
  const q=S.secret?('?token='+encodeURIComponent(S.secret)):'';
  S.wsTraffic=new WebSocket(proto+'//'+location.host+'/traffic'+q);
  S.wsTraffic.onmessage=e=>{try{const d=JSON.parse(e.data);$('#up').textContent=fmtB(d.up)+'/s';$('#down').textContent=fmtB(d.down)+'/s'}catch{}};
  S.wsLogs=new WebSocket(proto+'//'+location.host+'/logs'+q);
  S.wsLogs.onmessage=e=>{if(S.logsPaused)return;try{S.logs.push(JSON.parse(e.data));if(S.logs.length>400)S.logs.shift();if(S.tab==='logs')render()}catch{}};
}
async function boot(){
  try{
    const [v,cfg]=await Promise.all([api('/version'),api('/configs')]);
    $('#ver').textContent=v.version||'Flame';
    setModeUI(cfg.mode);
    connectWS();
    await refreshTab();
  }catch{}
}
setInterval(()=>{if(S.tab==='connections')refreshTab()},3000);
boot();
</script>
</body>
</html>
"""#
}
