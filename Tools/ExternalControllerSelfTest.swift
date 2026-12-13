import Foundation

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
    print("PASS: \(msg)")
}

final class MockControllerBackend: ExternalControllerBackend, @unchecked Sendable {
    private let lock = NSLock()
    var mode = "rule"
    var fakeIPv6 = false
    var selectedProxy = "NodeA"
    var connections: [(id: String, host: String, up: UInt64, down: UInt64)] = [
        ("conn-1", "example.com", 1024, 4096),
        ("conn-2", "google.com", 512, 2048),
    ]

    func getConfigs() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        return ["mode": mode, "fake-ip6": fakeIPv6, "port": 11096]
    }

    func patchConfigs(_ patch: [String: Any]) -> String? {
        lock.lock(); defer { lock.unlock() }
        if let m = patch["mode"] as? String { mode = m }
        if let f = patch["fake-ip6"] as? Bool { fakeIPv6 = f }
        return nil
    }

    func getProxies() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        return [
            "NodeA": ["name": "NodeA", "type": "vless", "history": [["delay": 42]]],
            "NodeB": ["name": "NodeB", "type": "trojan", "history": []],
            "PROXY": ["name": "PROXY", "type": "Selector", "all": ["NodeA", "NodeB"], "now": selectedProxy],
        ]
    }

    func getProxy(named name: String) -> [String: Any]? {
        getProxies()[name] as? [String: Any]
    }

    func selectProxy(group: String, member: String) -> (status: Int, error: String?) {
        lock.lock(); defer { lock.unlock() }
        guard group == "PROXY" else { return (404, "Group not found") }
        guard member == "NodeA" || member == "NodeB" else { return (400, "Invalid member") }
        selectedProxy = member
        return (204, nil)
    }

    func testProxyDelay(name: String, url: String, timeoutMs: Int,
                        completion: @escaping @Sendable (Result<Int, Error>) -> Void) {
        if name == "NodeA" {
            completion(.success(42))
        } else {
            completion(.failure(NSError(domain: "test", code: 504,
                                        userInfo: [NSLocalizedDescriptionKey: "timeout"])))
        }
    }

    func getRules() -> [[String: Any]] {
        [
            ["type": "DOMAIN-SUFFIX", "payload": "google.com", "proxy": "PROXY", "hits": 7],
            ["type": "MATCH", "payload": "", "proxy": "DIRECT", "hits": 12],
        ]
    }

    func getConnections() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        let items: [[String: Any]] = connections.map {
            ["id": $0.id, "metadata": ["host": $0.host], "upload": Int($0.up), "download": Int($0.down)]
        }
        let up = connections.reduce(UInt64(0)) { $0 + $1.up }
        let down = connections.reduce(UInt64(0)) { $0 + $1.down }
        return ["uploadTotal": Int(up), "downloadTotal": Int(down), "connections": items]
    }

    func closeAllConnections() {
        lock.lock(); connections.removeAll(); lock.unlock()
    }

    func closeConnection(id: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let before = connections.count
        connections.removeAll { $0.id == id }
        return connections.count < before
    }

    func currentTrafficBytes() -> (up: UInt64, down: UInt64) {
        (1536, 6144)
    }

    // MARK: - MITM / Capture / Rewrite / Script / PCAP Mock State
    var captureActive = false
    var captureSession = ""
    var pcapActive = false
    var pcapFile = ""
    var rewrites: [[String: Any]] = [
        [
            "id": "rw-init",
            "name": "Initial Rewrite",
            "kind": "header-response",
            "enabled": true,
            "match": "^https://api\\.example\\.com/.*",
            "replace": "X-Flame: 1",
            "hosts": ["api.example.com"],
            "reachable": true,
        ]
    ]
    var scriptEnabled = false
    var requestScript = ""
    var responseScript = ""

    let mockTransactions: [[String: Any]] = [
        [
            "id": "11111111-1111-1111-1111-111111111111",
            "method": "GET",
            "host": "api.example.com",
            "url": "https://api.example.com/v1/users?token=***",
            "status": 200,
            "notes": ["ok"],
        ],
        [
            "id": "22222222-2222-2222-2222-222222222222",
            "method": "POST",
            "host": "auth.example.com",
            "url": "https://auth.example.com/login",
            "status": 401,
            "notes": ["auth-failed"],
        ],
    ]

    func getMITMStatus() -> [String: Any]? {
        lock.lock(); defer { lock.unlock() }
        return [
            "mitmEnabled": true,
            "mitmActive": true,
            "caTrusted": true,
            "hostListCount": 3,
            "captureActive": captureActive,
            "captureSession": captureSession,
            "pcapActive": pcapActive,
            "pcapFile": pcapFile,
            "rewriteCount": rewrites.count,
            "scriptEnabled": scriptEnabled,
            "issues": [],
        ]
    }

    func getMITMTransactions(query: [String: String]) -> [String: Any]? {
        let host = query["host"]?.lowercased()
        let method = query["method"]?.uppercased()
        let status = query["status"]?.lowercased()
        let search = query["search"]?.lowercased()
        let limit = max(1, min(Int(query["limit"] ?? "") ?? 50, 200))

        let filtered = mockTransactions.filter { tx in
            if let host, !host.isEmpty, !((tx["host"] as? String)?.lowercased().contains(host) ?? false) {
                return false
            }
            if let method, !method.isEmpty, ((tx["method"] as? String)?.uppercased() != method) {
                return false
            }
            if let status, !status.isEmpty {
                let code = tx["status"] as? Int
                if status == "4xx" {
                    if code == nil || code! / 100 != 4 { return false }
                } else if let exact = Int(status), code != exact {
                    return false
                }
            }
            if let search, !search.isEmpty {
                let url = (tx["url"] as? String)?.lowercased() ?? ""
                let notes = (tx["notes"] as? [String]) ?? []
                if !url.contains(search) && !notes.contains(where: { $0.lowercased().contains(search) }) {
                    return false
                }
            }
            return true
        }
        return [
            "revision": 7,
            "total": filtered.count,
            "items": Array(filtered.suffix(limit)),
        ]
    }

    func getMITMTransactionDetail(id: String, query: [String: String]) -> (status: Int, body: [String: Any]) {
        guard let tx = mockTransactions.first(where: { ($0["id"] as? String) == id }) else {
            return (404, ["message": "Transaction not found"])
        }
        let maxBody = max(0, min(Int(query["max_body_bytes"] ?? "") ?? 65536, 262144))
        let fullBody = String(repeating: "A", count: 128)
        let truncated = fullBody.utf8.count > maxBody
        let slice = truncated ? String(fullBody.prefix(maxBody)) : fullBody
        var detail = tx
        detail["requestHeaders"] = [
            ["name": "Authorization", "value": "***"],
            ["name": "Cookie", "value": "***"],
            ["name": "Accept", "value": "application/json"],
        ]
        detail["responseHeaders"] = [
            ["name": "Content-Type", "value": "application/json"],
        ]
        detail["requestTrailers"] = []
        detail["responseTrailers"] = []
        detail["redactedNames"] = ["authorization", "cookie"]
        detail["requestBody"] = [
            "size": 0,
            "originalSize": 0,
            "truncated": false,
            "isText": false,
        ]
        detail["responseBody"] = [
            "size": slice.utf8.count,
            "originalSize": fullBody.utf8.count,
            "truncated": truncated,
            "isText": true,
            "contentType": "application/json",
            "text": slice,
        ]
        return (200, detail)
    }

    func startMITMCapture(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        let dur = max(1, min((body["max_duration"] as? Int) ?? 180, 600))
        let bytes = max(1024, min((body["max_bytes"] as? Int) ?? 50 * 1024 * 1024, 256 * 1024 * 1024))
        let reqs = max(1, min((body["max_requests"] as? Int) ?? 500, 2000))
        captureActive = true
        captureSession = "2026-12-13-024500"
        return (200, [
            "active": true,
            "session": captureSession,
            "limits": ["max_duration": dur, "max_bytes": bytes, "max_requests": reqs],
        ])
    }

    func stopMITMCapture() -> (status: Int, body: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        let prev = captureSession
        captureActive = false
        captureSession = ""
        return (200, ["active": false, "session": prev, "requestCount": 2, "bytes": 4096])
    }

    func listMITMSessions() -> [String: Any]? {
        ["sessions": [["name": "2026-12-13-024500", "requestCount": 2, "bytes": 4096, "filteredCount": 0]]]
    }

    func listMITMSessionRecords(sessionName: String, query: [String: String]) -> (status: Int, body: [String: Any]) {
        guard sessionName == "2026-12-13-024500" else { return (404, ["message": "Session not found"]) }
        return (200, ["total": 1, "items": [["sequence": 1, "method": "GET", "host": "api.example.com", "status": 200]]])
    }

    func getMITMSessionRecordDetail(sessionName: String, seq: Int, query: [String: String]) -> (status: Int, body: [String: Any]) {
        guard sessionName == "2026-12-13-024500", seq == 1 else { return (404, ["message": "Not found"]) }
        return (200, [
            "record": ["sequence": 1, "method": "GET", "host": "api.example.com", "status": 200],
            "headers": ["request": [["name": "Authorization", "value": "***"]], "response": [], "redactedNames": ["authorization"]],
            "requestBody": ["size": 0, "originalSize": 0, "truncated": false, "isText": false],
            "responseBody": ["size": 2, "originalSize": 2, "truncated": false, "isText": true, "text": "{}"],
        ])
    }

    func listMITMRewrites() -> [String: Any]? {
        lock.lock(); defer { lock.unlock() }
        return ["rules": rewrites]
    }

    func createMITMRewrite(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        guard let kind = body["kind"] as? String,
              let match = body["match"] as? String,
              let replace = body["replace"] as? String else {
            return (400, ["message": "Missing fields"])
        }
        let id = (body["id"] as? String) ?? "rw-new"
        let rule: [String: Any] = [
            "id": id,
            "name": (body["name"] as? String) ?? id,
            "kind": kind,
            "enabled": (body["enabled"] as? Bool) ?? true,
            "match": match,
            "replace": replace,
            "hosts": (body["hosts"] as? [String]) ?? [],
            "reachable": true,
        ]
        rewrites.append(rule)
        return (201, rule)
    }

    func updateMITMRewrite(id: String, body: [String: Any]) -> (status: Int, body: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        guard let idx = rewrites.firstIndex(where: { ($0["id"] as? String) == id }) else {
            return (404, ["message": "Not found"])
        }
        var item = rewrites[idx]
        if let enabled = body["enabled"] as? Bool { item["enabled"] = enabled }
        if let replace = body["replace"] as? String { item["replace"] = replace }
        rewrites[idx] = item
        return (200, item)
    }

    func deleteMITMRewrite(id: String) -> (status: Int, error: String?) {
        lock.lock(); defer { lock.unlock() }
        let before = rewrites.count
        rewrites.removeAll { ($0["id"] as? String) == id }
        return rewrites.count < before ? (204, nil) : (404, "Not found")
    }

    func getMITMScripts() -> [String: Any]? {
        lock.lock(); defer { lock.unlock() }
        return [
            "enabled": scriptEnabled,
            "requestScript": requestScript,
            "responseScript": responseScript,
            "issues": [],
        ]
    }

    func patchMITMScripts(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        if let req = body["requestScript"] as? String { requestScript = req }
        if let resp = body["responseScript"] as? String { responseScript = resp }
        if let en = body["enabled"] as? Bool, !en {
            requestScript = ""
            responseScript = ""
        }
        scriptEnabled = !requestScript.isEmpty || !responseScript.isEmpty
        return (200, [
            "enabled": scriptEnabled,
            "requestScript": requestScript,
            "responseScript": responseScript,
            "issues": [],
        ])
    }

    func getPcapStatus() -> [String: Any]? {
        lock.lock(); defer { lock.unlock() }
        return [
            "active": pcapActive,
            "file": pcapFile,
            "packets": pcapActive ? 12 : 0,
            "bytes": pcapActive ? 1400 : 0,
            "dropped": 0,
            "elapsed": 1.5,
            "maxBytes": 64 * 1024 * 1024,
            "maxDuration": 60,
        ]
    }

    func startPcap(body: [String: Any]) -> (status: Int, body: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        let dur = max(1, min((body["max_duration"] as? Int) ?? 60, 300))
        let bytes = max(1 * 1024 * 1024, min((body["max_bytes"] as? Int) ?? 64 * 1024 * 1024, 256 * 1024 * 1024))
        pcapActive = true
        pcapFile = "pcap-2026-12-13-024500.pcap"
        return (200, [
            "active": true,
            "file": pcapFile,
            "packets": 0,
            "bytes": 24,
            "dropped": 0,
            "elapsed": 0.0,
            "maxBytes": bytes,
            "maxDuration": dur,
        ])
    }

    func stopPcap() -> (status: Int, body: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        let prev = pcapFile
        pcapActive = false
        pcapFile = ""
        return (200, [
            "file": prev,
            "path": "/tmp/\(prev)",
            "packets": 42,
            "bytes": 8192,
            "dropped": 0,
            "duration": 2.5,
            "stopReason": "manual",
        ])
    }

    func listPcapFiles() -> [String: Any]? {
        ["files": [["name": "pcap-2026-12-13-024500.pcap", "path": "/tmp/pcap-2026-12-13-024500.pcap", "bytes": 8192, "modifiedAt": "2026-12-13T10:45:00Z"]]]
    }
}

/// 验证旧 Mock 不实现 `/mitm/*` 与 `/pcap/*` 时仍可通过默认实现编译并返回 501。
final class LegacyMockBackend: ExternalControllerBackend {
    func getConfigs() -> [String: Any] { [:] }
    func patchConfigs(_ patch: [String: Any]) -> String? { nil }
    func getProxies() -> [String: Any] { [:] }
    func getProxy(named name: String) -> [String: Any]? { nil }
    func selectProxy(group: String, member: String) -> (status: Int, error: String?) { (204, nil) }
    func testProxyDelay(name: String, url: String, timeoutMs: Int, completion: @escaping @Sendable (Result<Int, Error>) -> Void) {
        completion(.success(1))
    }
    func getRules() -> [[String: Any]] { [] }
    func getConnections() -> [String: Any] { [:] }
    func closeAllConnections() {}
    func closeConnection(id: String) -> Bool { false }
    func currentTrafficBytes() -> (up: UInt64, down: UInt64) { (0, 0) }
}

private func dispatchSync(_ router: ExternalControllerRouter, raw: String, isLoopbackClient: Bool = true) -> ExternalControllerAction {
    guard let req = ExternalHTTPRequest.parse(Data(raw.utf8), isLoopbackClient: isLoopbackClient) else {
        check(false, "failed to parse HTTP request: \(raw)")
        fatalError()
    }
    let sem = DispatchSemaphore(value: 0)
    nonisolated(unsafe) var out: ExternalControllerAction?
    router.handle(req) { action in
        out = action
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 2)
    return out!
}

@main
struct ExternalControllerSelfTest {
    static func main() {
        // 1. Settings & non-loopback-without-secret guardrail
        let disabled = ExternalControllerSettings.parse(address: "", secret: "")
        check(!disabled.settings.enabled, "empty address disables external controller")

        let loopbackOK = ExternalControllerSettings.parse(address: "127.0.0.1:9090", secret: "")
        check(loopbackOK.settings.enabled && loopbackOK.settings.bindHost == "127.0.0.1"
              && loopbackOK.settings.port == 9090 && loopbackOK.issues.isEmpty,
              "loopback 127.0.0.1:9090 allowed without secret")

        let nonLoopbackNoSecret = ExternalControllerSettings.parse(address: "0.0.0.0:9090", secret: "")
        check(nonLoopbackNoSecret.settings.enabled
              && nonLoopbackNoSecret.settings.bindHost == "127.0.0.1"
              && !nonLoopbackNoSecret.issues.isEmpty,
              "non-loopback 0.0.0.0:9090 without secret falls back to 127.0.0.1")

        let colonOnlyNoSecret = ExternalControllerSettings.parse(address: ":9090", secret: "")
        check(colonOnlyNoSecret.settings.bindHost == "127.0.0.1" && !colonOnlyNoSecret.issues.isEmpty,
              "wildcard :9090 without secret falls back to 127.0.0.1")

        let nonLoopbackWithSecret = ExternalControllerSettings.parse(address: "0.0.0.0:9090", secret: "s3cr3t")
        check(nonLoopbackWithSecret.settings.bindHost == "0.0.0.0" && nonLoopbackWithSecret.issues.isEmpty,
              "non-loopback 0.0.0.0:9090 with secret is permitted")

        let backend = MockControllerBackend()
        let router = ExternalControllerRouter(secret: "top-secret", backend: backend)

        // 2. Auth: missing / wrong token -> 401
        if case .http(let r1) = dispatchSync(router, raw: "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") {
            check(r1.status == 401, "missing Bearer token returns 401")
        } else { check(false, "expected HTTP 401") }

        if case .http(let r2) = dispatchSync(router, raw: "GET /version HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n") {
            check(r2.status == 401, "wrong Bearer token returns 401")
        } else { check(false, "expected HTTP 401") }

        // 3. CORS OPTIONS preflight (no auth required)
        if case .http(let rOpt) = dispatchSync(router, raw: "OPTIONS /proxies HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") {
            let wire = String(data: rOpt.serialize(), encoding: .utf8) ?? ""
            check(rOpt.status == 204
                  && wire.contains("Access-Control-Allow-Origin: *")
                  && wire.contains("Access-Control-Allow-Headers: Authorization, Content-Type"),
                  "OPTIONS preflight returns 204 with CORS headers")
        } else { check(false, "expected OPTIONS 204") }

        // 4. GET /version
        if case .http(let rVer) = dispatchSync(router, raw: "GET /version HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rVer.body)) as? [String: Any]
            check(rVer.status == 200 && (json?["version"] as? String) == "Flame-2.0.0" && (json?["meta"] as? Bool) == true,
                  "GET /version returns Flame-2.0.0 meta=true")
        } else { check(false, "expected /version 200") }

        // 5. GET / PATCH /configs
        let patchBody = "{\"mode\":\"global\",\"fake-ip6\":true}"
        if case .http(let rPatch) = dispatchSync(
            router,
            raw: "PATCH /configs HTTP/1.1\r\nAuthorization: Bearer top-secret\r\nContent-Length: \(patchBody.utf8.count)\r\n\r\n\(patchBody)")
        {
            check(rPatch.status == 204 && backend.mode == "global" && backend.fakeIPv6 == true,
                  "PATCH /configs updates mode and fake-ip6")
        } else { check(false, "expected PATCH /configs 204") }

        // 6. GET /proxies & PUT /proxies/:group
        if case .http(let rProx) = dispatchSync(router, raw: "GET /proxies HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rProx.body)) as? [String: Any]
            let proxies = json?["proxies"] as? [String: Any]
            let group = proxies?["PROXY"] as? [String: Any]
            check(rProx.status == 200 && (group?["now"] as? String) == "NodeA",
                  "GET /proxies returns PROXY group with now=NodeA")
        } else { check(false, "expected GET /proxies 200") }

        let putBody = "{\"name\":\"NodeB\"}"
        if case .http(let rPut) = dispatchSync(
            router,
            raw: "PUT /proxies/PROXY HTTP/1.1\r\nAuthorization: Bearer top-secret\r\nContent-Length: \(putBody.utf8.count)\r\n\r\n\(putBody)")
        {
            check(rPut.status == 204 && backend.selectedProxy == "NodeB",
                  "PUT /proxies/PROXY switches selection to NodeB")
        } else { check(false, "expected PUT /proxies/PROXY 204") }

        // 7. GET /proxies/:name/delay
        if case .http(let rDelay) = dispatchSync(
            router,
            raw: "GET /proxies/NodeA/delay?url=http://www.gstatic.com/generate_204&timeout=3000 HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n")
        {
            let json = (try? JSONSerialization.jsonObject(with: rDelay.body)) as? [String: Any]
            check(rDelay.status == 200 && (json?["delay"] as? Int) == 42,
                  "GET /proxies/NodeA/delay returns delay=42")
        } else { check(false, "expected GET /proxies/NodeA/delay 200") }

        // 8. GET /rules
        if case .http(let rRules) = dispatchSync(router, raw: "GET /rules HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rRules.body)) as? [String: Any]
            let rules = json?["rules"] as? [[String: Any]]
            check(rRules.status == 200 && rules?.count == 2 && (rules?.first?["hits"] as? Int) == 7,
                  "GET /rules returns rules with hit counts")
        } else { check(false, "expected GET /rules 200") }

        // 9. GET /connections, DELETE /connections/:id, DELETE /connections
        if case .http(let rConns) = dispatchSync(router, raw: "GET /connections HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rConns.body)) as? [String: Any]
            let list = json?["connections"] as? [[String: Any]]
            check(rConns.status == 200 && list?.count == 2 && (json?["uploadTotal"] as? Int) == 1536,
                  "GET /connections returns 2 active connections and totals")
        } else { check(false, "expected GET /connections 200") }

        if case .http(let rDelOne) = dispatchSync(router, raw: "DELETE /connections/conn-1 HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            check(rDelOne.status == 204 && backend.connections.count == 1,
                  "DELETE /connections/conn-1 cancels single connection")
        } else { check(false, "expected DELETE /connections/conn-1 204") }

        if case .http(let rDelAll) = dispatchSync(router, raw: "DELETE /connections HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            check(rDelAll.status == 204 && backend.connections.isEmpty,
                  "DELETE /connections cancels all connections")
        } else { check(false, "expected DELETE /connections 204") }

        // 10. WebSocket /traffic & /logs upgrade with ?token= and RFC 6455 frame encoding
        let wsKey = "dGhlIHNhbXBsZSBub25jZQ==" // RFC 6455 §1.3 test vector -> s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
        if case .http(let rWSUnauth) = dispatchSync(
            router,
            raw: "GET /traffic HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: \(wsKey)\r\n\r\n")
        {
            check(rWSUnauth.status == 401, "WS /traffic without token returns 401")
        } else { check(false, "expected WS 401") }

        if case .webSocketTraffic(let handshake) = dispatchSync(
            router,
            raw: "GET /traffic?token=top-secret HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: \(wsKey)\r\n\r\n")
        {
            let text = String(data: handshake, encoding: .utf8) ?? ""
            check(text.contains("HTTP/1.1 101 Switching Protocols")
                  && text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
                  "WS /traffic?token= upgrades with RFC 6455 Sec-WebSocket-Accept")
        } else { check(false, "expected WS /traffic upgrade") }

        if case .webSocketLogs(let handshake) = dispatchSync(
            router,
            raw: "GET /logs?token=top-secret HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: \(wsKey)\r\n\r\n")
        {
            let text = String(data: handshake, encoding: .utf8) ?? ""
            check(text.contains("HTTP/1.1 101 Switching Protocols"),
                  "WS /logs?token= upgrades cleanly")
        } else { check(false, "expected WS /logs upgrade") }

        let frame = ExternalControllerRouter.encodeWebSocketTextFrame("{\"up\":100,\"down\":200}")
        check(frame.count == 2 + "{\"up\":100,\"down\":200}".utf8.count
              && frame[0] == 0x81
              && Int(frame[1]) == "{\"up\":100,\"down\":200}".utf8.count,
              "RFC 6455 text frame encoding matches spec")

        check(ExternalHTTPRequest.parseContentLength(fromHeaderText: "POST /configs HTTP/1.1\r\nHost: x") == 0,
              "missing Content-Length returns 0")
        check(ExternalHTTPRequest.parseContentLength(fromHeaderText: "POST /configs HTTP/1.1\r\nContent-Length: 42") == 42,
              "valid Content-Length returns 42")
        check(ExternalHTTPRequest.parseContentLength(fromHeaderText: "POST /configs HTTP/1.1\r\nContent-Length: -10") == nil,
              "negative Content-Length rejected")
        check(ExternalHTTPRequest.parseContentLength(fromHeaderText: "POST /configs HTTP/1.1\r\nContent-Length: 2000000") == nil,
              "oversized Content-Length rejected")
        check(ExternalHTTPRequest.parseContentLength(fromHeaderText: "POST /configs HTTP/1.1\r\nContent-Length: abc") == nil,
              "non-numeric Content-Length rejected")

        // 11. Legacy mock compatibility (default implementations return 501)
        let legacyBackend = LegacyMockBackend()
        let legacyRouter = ExternalControllerRouter(secret: "", backend: legacyBackend)
        if case .http(let rLegacy) = dispatchSync(legacyRouter, raw: "GET /mitm/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") {
            check(rLegacy.status == 501, "legacy backend without MITM methods returns 501")
        } else { check(false, "expected 501 from legacy backend") }

        // 12. /mitm/* & /pcap/* auth rejection (401) and non-loopback write guard (403)
        for path in ["/mitm/status", "/mitm/transactions", "/mitm/rewrites", "/pcap/status"] {
            if case .http(let r) = dispatchSync(router, raw: "GET \(path) HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") {
                check(r.status == 401, "GET \(path) without Bearer returns 401")
            } else { check(false, "expected 401 for \(path)") }
        }
        if case .http(let rWrong) = dispatchSync(router, raw: "POST /pcap/start HTTP/1.1\r\nAuthorization: Bearer bad\r\n\r\n") {
            check(rWrong.status == 401, "POST /pcap/start with wrong Bearer returns 401")
        } else { check(false, "expected 401 for POST /pcap/start") }

        if case .http(let rNonLoop) = dispatchSync(
            router,
            raw: "POST /pcap/start HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n",
            isLoopbackClient: false
        ) {
            check(rNonLoop.status == 403, "POST /pcap/start from non-loopback returns 403")
        } else { check(false, "expected 403 for non-loopback write") }

        // 13. GET /mitm/status, /mitm/transactions filtering & redacted detail with body truncation
        if case .http(let rStatus) = dispatchSync(router, raw: "GET /mitm/status HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rStatus.body)) as? [String: Any]
            check(rStatus.status == 200 && (json?["mitmActive"] as? Bool) == true && (json?["rewriteCount"] as? Int) == 1,
                  "GET /mitm/status returns MITM overview")
        } else { check(false, "expected /mitm/status 200") }

        if case .http(let rTx) = dispatchSync(
            router,
            raw: "GET /mitm/transactions?host=auth.example.com&method=POST&status=4xx&search=login HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n"
        ) {
            let json = (try? JSONSerialization.jsonObject(with: rTx.body)) as? [String: Any]
            let items = json?["items"] as? [[String: Any]]
            check(rTx.status == 200 && items?.count == 1 && (items?.first?["status"] as? Int) == 401,
                  "GET /mitm/transactions filters by host/method/status/search")
        } else { check(false, "expected /mitm/transactions 200") }

        if case .http(let rDetail) = dispatchSync(
            router,
            raw: "GET /mitm/transactions/11111111-1111-1111-1111-111111111111?max_body_bytes=32 HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n"
        ) {
            let json = (try? JSONSerialization.jsonObject(with: rDetail.body)) as? [String: Any]
            let reqHeaders = json?["requestHeaders"] as? [[String: Any]]
            let authVal = reqHeaders?.first(where: { ($0["name"] as? String) == "Authorization" })?["value"] as? String
            let respBody = json?["responseBody"] as? [String: Any]
            check(rDetail.status == 200
                  && authVal == "***"
                  && (respBody?["truncated"] as? Bool) == true
                  && (respBody?["size"] as? Int) == 32
                  && (respBody?["originalSize"] as? Int) == 128,
                  "GET /mitm/transactions/:id redacts sensitive headers and truncates body")
        } else { check(false, "expected /mitm/transactions/:id 200") }

        // 14. L7 capture start/stop & sessions
        let capBody = "{\"max_duration\":9999,\"max_requests\":9999}"
        if case .http(let rCapStart) = dispatchSync(
            router,
            raw: "POST /mitm/capture/start HTTP/1.1\r\nAuthorization: Bearer top-secret\r\nContent-Length: \(capBody.utf8.count)\r\n\r\n\(capBody)"
        ) {
            let json = (try? JSONSerialization.jsonObject(with: rCapStart.body)) as? [String: Any]
            let limits = json?["limits"] as? [String: Any]
            check(rCapStart.status == 200
                  && (json?["active"] as? Bool) == true
                  && (limits?["max_duration"] as? Int) == 600
                  && (limits?["max_requests"] as? Int) == 2000,
                  "POST /mitm/capture/start clamps limits to hard upper bounds")
        } else { check(false, "expected /mitm/capture/start 200") }

        if case .http(let rCapStop) = dispatchSync(router, raw: "POST /mitm/capture/stop HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rCapStop.body)) as? [String: Any]
            check(rCapStop.status == 200 && (json?["active"] as? Bool) == false,
                  "POST /mitm/capture/stop stops active capture")
        } else { check(false, "expected /mitm/capture/stop 200") }

        if case .http(let rSess) = dispatchSync(router, raw: "GET /mitm/sessions/2026-12-13-024500/records/1 HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rSess.body)) as? [String: Any]
            let headers = json?["headers"] as? [String: Any]
            check(rSess.status == 200 && (headers?["redactedNames"] as? [String]) == ["authorization"],
                  "GET /mitm/sessions/:name/records/:seq returns redacted detail")
        } else { check(false, "expected session record detail 200") }

        // 15. Rewrite CRUD & Scripts PATCH
        let createRW = "{\"id\":\"rw-mcp\",\"kind\":\"header-response\",\"match\":\"^https://api\\\\.example\\\\.com/.*\",\"replace\":\"X-MCP: on\"}"
        if case .http(let rCreate) = dispatchSync(
            router,
            raw: "POST /mitm/rewrites HTTP/1.1\r\nAuthorization: Bearer top-secret\r\nContent-Length: \(createRW.utf8.count)\r\n\r\n\(createRW)"
        ) {
            let json = (try? JSONSerialization.jsonObject(with: rCreate.body)) as? [String: Any]
            check(rCreate.status == 201 && (json?["id"] as? String) == "rw-mcp",
                  "POST /mitm/rewrites creates rewrite rule (201)")
        } else { check(false, "expected POST /mitm/rewrites 201") }

        let patchRW = "{\"enabled\":false}"
        if case .http(let rPatchRW) = dispatchSync(
            router,
            raw: "PATCH /mitm/rewrites/rw-mcp HTTP/1.1\r\nAuthorization: Bearer top-secret\r\nContent-Length: \(patchRW.utf8.count)\r\n\r\n\(patchRW)"
        ) {
            let json = (try? JSONSerialization.jsonObject(with: rPatchRW.body)) as? [String: Any]
            check(rPatchRW.status == 200 && (json?["enabled"] as? Bool) == false,
                  "PATCH /mitm/rewrites/:id toggles rewrite rule")
        } else { check(false, "expected PATCH /mitm/rewrites/:id 200") }

        if case .http(let rDelRW) = dispatchSync(router, raw: "DELETE /mitm/rewrites/rw-mcp HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            check(rDelRW.status == 204 && backend.rewrites.count == 1,
                  "DELETE /mitm/rewrites/:id removes rewrite rule (204)")
        } else { check(false, "expected DELETE /mitm/rewrites/:id 204") }

        let patchScript = "{\"responseScript\":\"function onResponse(r){ return r; }\"}"
        if case .http(let rScript) = dispatchSync(
            router,
            raw: "PATCH /mitm/scripts HTTP/1.1\r\nAuthorization: Bearer top-secret\r\nContent-Length: \(patchScript.utf8.count)\r\n\r\n\(patchScript)"
        ) {
            let json = (try? JSONSerialization.jsonObject(with: rScript.body)) as? [String: Any]
            check(rScript.status == 200 && (json?["enabled"] as? Bool) == true,
                  "PATCH /mitm/scripts updates response script")
        } else { check(false, "expected PATCH /mitm/scripts 200") }

        // 16. PCAP start / status / stop / files
        let pcapStartBody = "{\"max_duration\":999,\"max_bytes\":999999999}"
        if case .http(let rPcapStart) = dispatchSync(
            router,
            raw: "POST /pcap/start HTTP/1.1\r\nAuthorization: Bearer top-secret\r\nContent-Length: \(pcapStartBody.utf8.count)\r\n\r\n\(pcapStartBody)"
        ) {
            let json = (try? JSONSerialization.jsonObject(with: rPcapStart.body)) as? [String: Any]
            check(rPcapStart.status == 200
                  && (json?["active"] as? Bool) == true
                  && (json?["maxDuration"] as? Int) == 300
                  && (json?["maxBytes"] as? Int) == 256 * 1024 * 1024,
                  "POST /pcap/start starts recording with clamped limits")
        } else { check(false, "expected POST /pcap/start 200") }

        if case .http(let rPcapSt) = dispatchSync(router, raw: "GET /pcap/status HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rPcapSt.body)) as? [String: Any]
            check(rPcapSt.status == 200 && (json?["active"] as? Bool) == true && (json?["packets"] as? Int) == 12,
                  "GET /pcap/status reports active recording")
        } else { check(false, "expected GET /pcap/status 200") }

        if case .http(let rPcapStop) = dispatchSync(router, raw: "POST /pcap/stop HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rPcapStop.body)) as? [String: Any]
            check(rPcapStop.status == 200 && (json?["packets"] as? Int) == 42 && !backend.pcapActive,
                  "POST /pcap/stop finishes recording and returns summary")
        } else { check(false, "expected POST /pcap/stop 200") }

        if case .http(let rPcapFiles) = dispatchSync(router, raw: "GET /pcap/files HTTP/1.1\r\nAuthorization: Bearer top-secret\r\n\r\n") {
            let json = (try? JSONSerialization.jsonObject(with: rPcapFiles.body)) as? [String: Any]
            let files = json?["files"] as? [[String: Any]]
            check(rPcapFiles.status == 200 && files?.count == 1,
                  "GET /pcap/files lists recorded pcap files")
        } else { check(false, "expected GET /pcap/files 200") }

        print("ALL EXTERNAL CONTROLLER TESTS PASSED")
    }
}
