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
}

private func dispatchSync(_ router: ExternalControllerRouter, raw: String) -> ExternalControllerAction {
    guard let req = ExternalHTTPRequest.parse(Data(raw.utf8)) else {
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

        print("ALL EXTERNAL CONTROLLER TESTS PASSED")
    }
}
