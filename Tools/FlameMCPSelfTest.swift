import Foundation
import Darwin

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
    print("PASS: \(msg)")
}

// MARK: - 轻量本地回环 Mock HTTP Server（POSIX Socket）

final class LocalMockFlameServer: @unchecked Sendable {
    let secret: String
    let pcapFilePath: String
    private(set) var port: UInt16 = 0
    private var listenFD: Int32 = -1
    private let lock = NSLock()
    private var stopped = false

    private var rewrites: [[String: Any]] = [
        [
            "id": "rw-existing",
            "name": "Existing Rule",
            "kind": "header-response",
            "enabled": true,
            "match": "^https://api\\.example\\.com/.*",
            "replace": "X-Origin: 1",
            "hosts": ["api.example.com"],
            "reachable": true,
        ]
    ]
    private var scriptEnabled = false
    private var reqScript = ""
    private var respScript = ""
    private var captureActive = false
    private var pcapActive = false

    init(secret: String, pcapFilePath: String) {
        self.secret = secret
        self.pcapFilePath = pcapFilePath
    }

    func start() throws {
        listenFD = socket(AF_INET, SOCK_STREAM, 0)
        guard listenFD >= 0 else {
            throw NSError(domain: "MockServer", code: 1, userInfo: [NSLocalizedDescriptionKey: "socket failed"])
        }
        var yes: Int32 = 1
        setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0, listen(listenFD, 32) == 0 else {
            close(listenFD)
            throw NSError(domain: "MockServer", code: 2, userInfo: [NSLocalizedDescriptionKey: "bind/listen failed"])
        }

        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(listenFD, $0, &len)
            }
        }
        self.port = UInt16(bigEndian: bound.sin_port)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
    }

    func stop() {
        lock.lock()
        stopped = true
        let fd = listenFD
        listenFD = -1
        lock.unlock()
        if fd >= 0 {
            shutdown(fd, SHUT_RDWR)
            close(fd)
        }
    }

    private func acceptLoop() {
        while true {
            lock.lock()
            let fd = listenFD
            let isStopped = stopped
            lock.unlock()
            if isStopped || fd < 0 { break }

            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(fd, $0, &clientLen)
                }
            }
            if clientFD < 0 { continue }
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handleClient(clientFD)
            }
        }
    }

    private func handleClient(_ fd: Int32) {
        defer { close(fd) }
        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        var expectedTotal: Int?

        while true {
            let n = recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            raw.append(contentsOf: buf[0..<n])
            if expectedTotal == nil, let range = raw.range(of: sep) {
                let headStr = String(data: raw[..<range.lowerBound], encoding: .utf8) ?? ""
                var cl = 0
                for line in headStr.components(separatedBy: "\r\n") {
                    if line.lowercased().hasPrefix("content-length:"),
                       let colon = line.firstIndex(of: ":") {
                        cl = Int(line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)) ?? 0
                    }
                }
                expectedTotal = range.upperBound + cl
            }
            if let total = expectedTotal, raw.count >= total { break }
        }

        guard let range = raw.range(of: sep),
              let headStr = String(data: raw[..<range.lowerBound], encoding: .utf8) else {
            return
        }
        let lines = headStr.components(separatedBy: "\r\n")
        guard let reqLine = lines.first else { return }
        let parts = reqLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0]).uppercased()
        let rawTarget = String(parts[1])

        let path: String
        var query: [String: String] = [:]
        if let qIdx = rawTarget.firstIndex(of: "?") {
            path = String(rawTarget[..<qIdx])
            let qStr = String(rawTarget[rawTarget.index(after: qIdx)...])
            for pair in qStr.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                let k = String(kv[0]).removingPercentEncoding ?? String(kv[0])
                let v = kv.count > 1 ? (String(kv[1]).removingPercentEncoding ?? String(kv[1])) : ""
                query[k] = v
            }
        } else {
            path = rawTarget
        }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                headers[line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()] =
                    line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
        }
        let body = Data(raw[range.upperBound...])

        let (status, respObj) = route(method: method, path: path, query: query, headers: headers, body: body)
        var respBody = Data()
        if let respObj {
            respBody = (try? JSONSerialization.data(withJSONObject: respObj, options: [.sortedKeys])) ?? Data()
        }
        var head = "HTTP/1.1 \(status) OK\r\n"
        if !respBody.isEmpty {
            head += "Content-Type: application/json; charset=utf-8\r\n"
        }
        head += "Content-Length: \(respBody.count)\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8)
        out.append(respBody)
        out.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            var sent = 0
            while sent < out.count {
                let w = send(fd, base.advanced(by: sent), out.count - sent, 0)
                if w <= 0 { break }
                sent += w
            }
        }
    }

    private func route(method: String, path: String, query: [String: String], headers: [String: String], body: Data) -> (Int, Any?) {
        if headers["authorization"] != "Bearer \(secret)" {
            return (401, ["message": "Unauthorized"])
        }
        let jsonBody = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]

        lock.lock(); defer { lock.unlock() }
        switch (method, path) {
        case ("GET", "/configs"):
            return (200, ["mode": "rule", "port": 11096, "socks-port": 11097])
        case ("GET", "/mitm/status"):
            return (200, [
                "mitmEnabled": true, "mitmActive": true, "caTrusted": true, "hostListCount": 2,
                "captureActive": captureActive, "captureSession": captureActive ? "2026-12-13-024500" : "",
                "pcapActive": pcapActive, "pcapFile": pcapActive ? URL(fileURLWithPath: pcapFilePath).lastPathComponent : "",
                "rewriteCount": rewrites.count, "scriptEnabled": scriptEnabled, "issues": [],
            ])
        case ("GET", "/pcap/status"):
            return (200, ["active": pcapActive, "file": pcapActive ? URL(fileURLWithPath: pcapFilePath).lastPathComponent : "", "packets": 6, "bytes": 512, "dropped": 0, "elapsed": 1.0, "maxBytes": 67108864, "maxDuration": 60])
        case ("GET", "/connections"):
            return (200, ["uploadTotal": 100, "downloadTotal": 200, "connections": [["id": "c-1", "metadata": ["host": "api.example.com"]]]])
        case ("GET", "/mitm/transactions"):
            let host = query["host"] ?? ""
            var items: [[String: Any]] = [
                ["id": "11111111-1111-1111-1111-111111111111", "method": "GET", "host": "api.example.com", "status": 200, "url": "https://api.example.com/v1/items"],
                ["id": "22222222-2222-2222-2222-222222222222", "method": "POST", "host": "auth.example.com", "status": 401, "url": "https://auth.example.com/login"],
            ]
            if !host.isEmpty {
                items = items.filter { ($0["host"] as? String)?.contains(host) == true }
            }
            return (200, ["revision": 3, "total": items.count, "items": items])
        case ("GET", "/mitm/transactions/11111111-1111-1111-1111-111111111111"):
            let maxBytes = Int(query["max_body_bytes"] ?? "") ?? 65536
            let full = String(repeating: "x", count: 100)
            let trunc = full.utf8.count > maxBytes
            let text = trunc ? String(full.prefix(maxBytes)) : full
            return (200, [
                "id": "11111111-1111-1111-1111-111111111111",
                "method": "GET",
                "host": "api.example.com",
                "status": 200,
                "requestHeaders": [["name": "Authorization", "value": "***"], ["name": "Accept", "value": "application/json"]],
                "responseHeaders": [["name": "Content-Type", "value": "application/json"]],
                "redactedNames": ["authorization"],
                "responseBody": ["size": text.utf8.count, "originalSize": 100, "truncated": trunc, "isText": true, "text": text],
            ])
        case ("POST", "/mitm/capture/start"):
            captureActive = true
            return (200, ["active": true, "session": "2026-12-13-024500", "limits": ["max_duration": 120, "max_bytes": 52428800, "max_requests": 500]])
        case ("POST", "/mitm/capture/stop"):
            captureActive = false
            return (200, ["active": false, "session": "2026-12-13-024500", "requestCount": 4, "bytes": 2048])
        case ("GET", "/mitm/sessions"):
            return (200, ["sessions": [["name": "2026-12-13-024500", "requestCount": 4, "bytes": 2048]]])
        case ("GET", "/mitm/sessions/2026-12-13-024500/records"):
            return (200, ["total": 1, "items": [["sequence": 1, "method": "GET", "host": "api.example.com", "status": 200]]])
        case ("GET", "/mitm/sessions/2026-12-13-024500/records/1"):
            return (200, ["record": ["sequence": 1, "host": "api.example.com", "status": 200], "headers": ["redactedNames": ["cookie"]], "responseBody": ["isText": true, "text": "{\"ok\":true}"]])
        case ("GET", "/mitm/rewrites"):
            return (200, ["rules": rewrites])
        case ("POST", "/mitm/rewrites"):
            let id = (jsonBody["id"] as? String) ?? "rw-mcp-1"
            var rule = jsonBody
            rule["id"] = id
            rule["reachable"] = true
            rewrites.append(rule)
            return (201, rule)
        case ("GET", "/mitm/scripts"):
            return (200, ["enabled": scriptEnabled, "requestScript": reqScript, "responseScript": respScript, "issues": []])
        case ("PATCH", "/mitm/scripts"):
            if let r = jsonBody["requestScript"] as? String { reqScript = r }
            if let s = jsonBody["responseScript"] as? String { respScript = s }
            if let en = jsonBody["enabled"] as? Bool, !en { reqScript = ""; respScript = "" }
            scriptEnabled = !reqScript.isEmpty || !respScript.isEmpty
            return (200, ["enabled": scriptEnabled, "requestScript": reqScript, "responseScript": respScript, "issues": []])
        case ("POST", "/pcap/start"):
            pcapActive = true
            return (200, ["active": true, "file": URL(fileURLWithPath: pcapFilePath).lastPathComponent, "packets": 0, "bytes": 24, "dropped": 0, "elapsed": 0, "maxBytes": 67108864, "maxDuration": 60])
        case ("POST", "/pcap/stop"):
            pcapActive = false
            return (200, ["file": URL(fileURLWithPath: pcapFilePath).lastPathComponent, "path": pcapFilePath, "packets": 6, "bytes": 512, "dropped": 0, "duration": 1.2, "stopReason": "manual"])
        case ("GET", "/pcap/files"):
            return (200, ["files": [["name": URL(fileURLWithPath: pcapFilePath).lastPathComponent, "path": pcapFilePath, "bytes": 512, "modifiedAt": "2026-12-13T10:45:00Z"]]])
        default:
            if method == "PATCH", path.hasPrefix("/mitm/rewrites/") {
                let id = String(path.dropFirst("/mitm/rewrites/".count))
                guard let idx = rewrites.firstIndex(where: { ($0["id"] as? String) == id }) else {
                    return (404, ["message": "Not found"])
                }
                if let en = jsonBody["enabled"] as? Bool { rewrites[idx]["enabled"] = en }
                return (200, rewrites[idx])
            }
            if method == "DELETE", path.hasPrefix("/mitm/rewrites/") {
                let id = String(path.dropFirst("/mitm/rewrites/".count))
                rewrites.removeAll { ($0["id"] as? String) == id }
                return (204, nil)
            }
            return (404, ["message": "Not Found: \(method) \(path)"])
        }
    }
}

// MARK: - 合成测试用 LINKTYPE_RAW .pcap（含 TCP SYN/重传/RST、TLS ClientHello SNI、DNS 失败与未响应）

private func writeSyntheticPcap(to path: String) throws {
    var out = Data()
    func appendLE16(_ v: UInt16) { out.append(UInt8(v & 0xFF)); out.append(UInt8((v >> 8) & 0xFF)) }
    func appendLE32(_ v: UInt32) {
        out.append(UInt8(v & 0xFF)); out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8((v >> 16) & 0xFF)); out.append(UInt8((v >> 24) & 0xFF))
    }
    func appendBE16(_ d: inout Data, _ v: UInt16) { d.append(UInt8((v >> 8) & 0xFF)); d.append(UInt8(v & 0xFF)) }
    func appendBE32(_ d: inout Data, _ v: UInt32) {
        d.append(UInt8((v >> 24) & 0xFF)); d.append(UInt8((v >> 16) & 0xFF))
        d.append(UInt8((v >> 8) & 0xFF)); d.append(UInt8(v & 0xFF))
    }
    func makeIPv4(proto: UInt8, src: [UInt8], dst: [UInt8], payload: Data) -> Data {
        var ip = Data([0x45, 0x00])
        appendBE16(&ip, UInt16(20 + payload.count))
        ip.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 64, proto, 0x00, 0x00])
        ip.append(contentsOf: src)
        ip.append(contentsOf: dst)
        ip.append(payload)
        return ip
    }
    func makeTCP(sp: UInt16, dp: UInt16, seq: UInt32, flags: UInt8, payload: Data = Data()) -> Data {
        var tcp = Data()
        appendBE16(&tcp, sp); appendBE16(&tcp, dp)
        appendBE32(&tcp, seq); appendBE32(&tcp, 0)
        tcp.append(contentsOf: [0x50, flags, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00])
        tcp.append(payload)
        return tcp
    }
    func makeUDP(sp: UInt16, dp: UInt16, payload: Data) -> Data {
        var udp = Data()
        appendBE16(&udp, sp); appendBE16(&udp, dp)
        appendBE16(&udp, UInt16(8 + payload.count)); appendBE16(&udp, 0)
        udp.append(payload)
        return udp
    }
    func makeTLSClientHello(sni: String) -> Data {
        let sniBytes = Data(sni.utf8)
        var sniExt = Data()
        appendBE16(&sniExt, 0x0000) // server_name
        appendBE16(&sniExt, UInt16(5 + sniBytes.count))
        appendBE16(&sniExt, UInt16(3 + sniBytes.count))
        sniExt.append(0x00) // host_name
        appendBE16(&sniExt, UInt16(sniBytes.count))
        sniExt.append(sniBytes)

        var body = Data([0x03, 0x03]) // TLS 1.2
        body.append(Data(repeating: 0xAA, count: 32)) // random
        body.append(0x00) // session_id len
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // cipher suites
        body.append(contentsOf: [0x01, 0x00]) // compression
        appendBE16(&body, UInt16(sniExt.count))
        body.append(sniExt)

        var hs = Data([0x01])
        let len = body.count
        hs.append(UInt8((len >> 16) & 0xFF))
        hs.append(UInt8((len >> 8) & 0xFF))
        hs.append(UInt8(len & 0xFF))
        hs.append(body)

        var rec = Data([0x16, 0x03, 0x01])
        appendBE16(&rec, UInt16(hs.count))
        rec.append(hs)
        return rec
    }
    func makeDNS(id: UInt16, flags: UInt16, domain: String) -> Data {
        var dns = Data()
        appendBE16(&dns, id); appendBE16(&dns, flags)
        appendBE16(&dns, 1); appendBE16(&dns, 0); appendBE16(&dns, 0); appendBE16(&dns, 0)
        for label in domain.split(separator: ".") {
            let b = Data(label.utf8)
            dns.append(UInt8(b.count))
            dns.append(b)
        }
        dns.append(0x00)
        appendBE16(&dns, 1); appendBE16(&dns, 1) // A IN
        return dns
    }
    func addPacket(_ pkt: Data, sec: UInt32) {
        appendLE32(sec); appendLE32(0)
        appendLE32(UInt32(pkt.count)); appendLE32(UInt32(pkt.count))
        out.append(pkt)
    }

    // Global Header (LINKTYPE_RAW = 101)
    appendLE32(0xA1B2_C3D4); appendLE16(2); appendLE16(4)
    appendLE32(0); appendLE32(0); appendLE32(262144); appendLE32(101)

    let client: [UInt8] = [10, 0, 0, 2]
    let server: [UInt8] = [93, 184, 216, 34]
    let dnsSrv: [UInt8] = [8, 8, 8, 8]

    let ch = makeTLSClientHello(sni: "api.example.com")
    addPacket(makeIPv4(proto: 6, src: client, dst: server, payload: makeTCP(sp: 50000, dp: 443, seq: 1, flags: 0x02)), sec: 1000)
    addPacket(makeIPv4(proto: 6, src: client, dst: server, payload: makeTCP(sp: 50000, dp: 443, seq: 2, flags: 0x18, payload: ch)), sec: 1001)
    // Retransmission of same seq+len
    addPacket(makeIPv4(proto: 6, src: client, dst: server, payload: makeTCP(sp: 50000, dp: 443, seq: 2, flags: 0x18, payload: ch)), sec: 1002)
    // RST from server
    addPacket(makeIPv4(proto: 6, src: server, dst: client, payload: makeTCP(sp: 443, dp: 50000, seq: 10, flags: 0x04)), sec: 1003)
    // DNS query #1 -> SERVFAIL (rcode 2)
    addPacket(makeIPv4(proto: 17, src: client, dst: dnsSrv, payload: makeUDP(sp: 53000, dp: 53, payload: makeDNS(id: 0x1234, flags: 0x0100, domain: "bad.example.com"))), sec: 1004)
    addPacket(makeIPv4(proto: 17, src: dnsSrv, dst: client, payload: makeUDP(sp: 53, dp: 53000, payload: makeDNS(id: 0x1234, flags: 0x8182, domain: "bad.example.com"))), sec: 1005)
    // DNS query #2 -> unanswered
    addPacket(makeIPv4(proto: 17, src: client, dst: dnsSrv, payload: makeUDP(sp: 53001, dp: 53, payload: makeDNS(id: 0x5678, flags: 0x0100, domain: "timeout.example.com"))), sec: 1006)

    try out.write(to: URL(fileURLWithPath: path))
}

// MARK: - Stdio MCP 客户端驱动

final class MCPProcessClient {
    let proc = Process()
    let inPipe = Pipe()
    let outPipe = Pipe()
    private var readBuffer = Data()

    init(binaryPath: String, apiURL: String, secret: String) throws {
        proc.executableURL = URL(fileURLWithPath: binaryPath)
        proc.arguments = ["--api-url", apiURL, "--secret", secret]
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.standardError
        try proc.run()
    }

    func send(_ obj: [String: Any]) throws {
        var data = try JSONSerialization.data(withJSONObject: obj, options: [])
        data.append(0x0A)
        inPipe.fileHandleForWriting.write(data)
    }

    func readResponse() throws -> [String: Any] {
        let fh = outPipe.fileHandleForReading
        while true {
            if let nl = readBuffer.firstIndex(of: 0x0A) {
                let lineData = readBuffer[..<nl]
                readBuffer.removeSubrange(...nl)
                guard let obj = (try? JSONSerialization.jsonObject(with: lineData)) as? [String: Any] else {
                    throw NSError(domain: "MCPClient", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid JSON line from flame-mcp"])
                }
                return obj
            }
            let chunk = fh.availableData
            if chunk.isEmpty {
                throw NSError(domain: "MCPClient", code: 2, userInfo: [NSLocalizedDescriptionKey: "EOF from flame-mcp"])
            }
            readBuffer.append(chunk)
        }
    }

    func callTool(id: Int, name: String, arguments: [String: Any] = [:]) throws -> (isError: Bool, payload: [String: Any]) {
        try send([
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": ["name": name, "arguments": arguments],
        ])
        let resp = try readResponse()
        let result = resp["result"] as? [String: Any] ?? [:]
        let isError = (result["isError"] as? Bool) ?? false
        let content = (result["content"] as? [[String: Any]])?.first
        let text = (content?["text"] as? String) ?? "{}"
        let parsed = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] ?? ["raw": text]
        return (isError, parsed)
    }

    func close() {
        inPipe.fileHandleForWriting.closeFile()
        proc.waitUntilExit()
    }
}

@main
struct FlameMCPSelfTest {
    static func main() {
        guard CommandLine.arguments.count >= 2 else {
            fputs("Usage: FlameMCPSelfTest <path-to-flame-mcp>\n", stderr)
            exit(2)
        }
        let mcpBin = CommandLine.arguments[1]
        let pcapPath = "/tmp/flame-mcp-selftest-\(getpid()).pcap"
        defer { try? FileManager.default.removeItem(atPath: pcapPath) }

        do {
            try writeSyntheticPcap(to: pcapPath)
            let server = LocalMockFlameServer(secret: "mcp-test-secret", pcapFilePath: pcapPath)
            try server.start()
            defer { server.stop() }
            let apiURL = "http://127.0.0.1:\(server.port)"

            let client = try MCPProcessClient(binaryPath: mcpBin, apiURL: apiURL, secret: "mcp-test-secret")
            defer { client.close() }

            // 1. initialize
            try client.send([
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": ["protocolVersion": "2025-03-26", "clientInfo": ["name": "selftest", "version": "1.0"]],
            ])
            let initResp = try client.readResponse()
            let initRes = initResp["result"] as? [String: Any]
            check((initRes?["protocolVersion"] as? String) == "2025-03-26"
                  && ((initRes?["serverInfo"] as? [String: Any])?["name"] as? String) == "flame-mcp",
                  "initialize negotiates protocolVersion and serverInfo")

            // 2. notifications/initialized (no reply) + ping
            try client.send(["jsonrpc": "2.0", "method": "notifications/initialized"])
            try client.send(["jsonrpc": "2.0", "id": 2, "method": "ping"])
            let pingResp = try client.readResponse()
            check((pingResp["id"] as? Int) == 2 && pingResp["result"] != nil,
                  "notifications/initialized ignored and ping succeeds")

            // 3. tools/list -> 22 tools with annotations
            try client.send(["jsonrpc": "2.0", "id": 3, "method": "tools/list"])
            let listResp = try client.readResponse()
            let tools = ((listResp["result"] as? [String: Any])?["tools"] as? [[String: Any]]) ?? []
            let toolNames = Set(tools.compactMap { $0["name"] as? String })
            let expected: Set<String> = [
                "flame_status", "flame_connections", "flame_list_transactions", "flame_get_transaction",
                "flame_capture_control", "flame_list_sessions", "flame_search_session",
                "flame_list_rewrites", "flame_manage_rewrite", "flame_manage_script",
                "flame_pcap_control", "flame_pcap_analyze",
                "flame_set_mode", "flame_proxies", "flame_select_proxy", "flame_test_delay",
                "flame_list_rules", "flame_close_connections",
                "flame_tunnel_control", "flame_profiles", "flame_manage_rule", "flame_general_settings",
            ]
            check(tools.count == 22 && toolNames == expected, "tools/list exposes all 22 expected MCP tools")

            // 4. flame_status & flame_connections
            let st = try client.callTool(id: 4, name: "flame_status")
            check(!st.isError && ((st.payload["mitm"] as? [String: Any])?["mitmActive"] as? Bool) == true,
                  "flame_status aggregates /configs + /mitm/status + /pcap/status")

            let conns = try client.callTool(id: 5, name: "flame_connections")
            check(!conns.isError && ((conns.payload["connections"] as? [[String: Any]])?.count == 1),
                  "flame_connections returns active connections")

            // 5. flame_list_transactions & flame_get_transaction
            let txs = try client.callTool(id: 6, name: "flame_list_transactions", arguments: ["host": "api.example.com"])
            check(!txs.isError && ((txs.payload["items"] as? [[String: Any]])?.count == 1),
                  "flame_list_transactions filters by host")

            let txDetail = try client.callTool(id: 7, name: "flame_get_transaction", arguments: [
                "id": "11111111-1111-1111-1111-111111111111",
                "max_body_bytes": 16,
            ])
            let respBody = txDetail.payload["responseBody"] as? [String: Any]
            let reqHeaders = txDetail.payload["requestHeaders"] as? [[String: Any]]
            let authVal = reqHeaders?.first(where: { ($0["name"] as? String) == "Authorization" })?["value"] as? String
            check(!txDetail.isError && authVal == "***" && (respBody?["truncated"] as? Bool) == true && (respBody?["size"] as? Int) == 16,
                  "flame_get_transaction returns redacted headers and truncated body")

            // 6. flame_capture_control, flame_list_sessions, flame_search_session
            let capStart = try client.callTool(id: 8, name: "flame_capture_control", arguments: ["action": "start", "max_duration": 120])
            check(!capStart.isError && (capStart.payload["active"] as? Bool) == true, "flame_capture_control(start) succeeds")
            let capStop = try client.callTool(id: 9, name: "flame_capture_control", arguments: ["action": "stop"])
            check(!capStop.isError && (capStop.payload["active"] as? Bool) == false, "flame_capture_control(stop) succeeds")

            let sess = try client.callTool(id: 10, name: "flame_list_sessions")
            check(!sess.isError && ((sess.payload["sessions"] as? [[String: Any]])?.count == 1), "flame_list_sessions succeeds")

            let sessRec = try client.callTool(id: 11, name: "flame_search_session", arguments: ["session": "2026-12-13-024500", "seq": 1])
            check(!sessRec.isError && ((sessRec.payload["record"] as? [String: Any])?["sequence"] as? Int) == 1, "flame_search_session(seq) succeeds")

            // 7. flame_list_rewrites & flame_manage_rewrite (create / toggle / delete)
            let rwList = try client.callTool(id: 12, name: "flame_list_rewrites")
            check(!rwList.isError && ((rwList.payload["rules"] as? [[String: Any]])?.count == 1), "flame_list_rewrites succeeds")

            let rwCreate = try client.callTool(id: 13, name: "flame_manage_rewrite", arguments: [
                "action": "create", "id": "rw-e2e", "kind": "header-response",
                "match": "^https://api\\.example\\.com/.*", "replace": "X-E2E: 1",
            ])
            check(!rwCreate.isError && (rwCreate.payload["id"] as? String) == "rw-e2e", "flame_manage_rewrite(create) succeeds")

            let rwToggle = try client.callTool(id: 14, name: "flame_manage_rewrite", arguments: [
                "action": "toggle", "id": "rw-e2e", "enabled": false,
            ])
            check(!rwToggle.isError && (rwToggle.payload["enabled"] as? Bool) == false, "flame_manage_rewrite(toggle) succeeds")

            let rwDelete = try client.callTool(id: 15, name: "flame_manage_rewrite", arguments: [
                "action": "delete", "id": "rw-e2e",
            ])
            check(!rwDelete.isError && (rwDelete.payload["deleted"] as? Bool) == true, "flame_manage_rewrite(delete) succeeds")

            // 8. flame_manage_script
            let scrUpd = try client.callTool(id: 16, name: "flame_manage_script", arguments: [
                "action": "update", "response_script": "function onResponse(r){ return r; }",
            ])
            check(!scrUpd.isError && (scrUpd.payload["enabled"] as? Bool) == true, "flame_manage_script(update) succeeds")

            // 9. flame_pcap_control & flame_pcap_analyze (both swift fallback and default path)
            let pcStart = try client.callTool(id: 17, name: "flame_pcap_control", arguments: ["action": "start", "max_duration": 30])
            check(!pcStart.isError && (pcStart.payload["active"] as? Bool) == true, "flame_pcap_control(start) succeeds")

            let pcStop = try client.callTool(id: 18, name: "flame_pcap_control", arguments: ["action": "stop"])
            check(!pcStop.isError && (pcStop.payload["packets"] as? Int) == 6, "flame_pcap_control(stop) succeeds")

            let analyzeSwift = try client.callTool(id: 19, name: "flame_pcap_analyze", arguments: [
                "file": URL(fileURLWithPath: pcapPath).lastPathComponent,
                "force_swift": true,
            ])
            let dns = analyzeSwift.payload["dns"] as? [String: Any]
            let tcp = analyzeSwift.payload["tcp"] as? [String: Any]
            let tls = analyzeSwift.payload["tls"] as? [String: Any]
            let topSNI = tls?["topSNI"] as? [[String: Any]]
            check(!analyzeSwift.isError
                  && (analyzeSwift.payload["engine"] as? String) == "swift-fallback"
                  && (analyzeSwift.payload["totalPackets"] as? Int) == 7
                  && (tcp?["syn"] as? Int) == 1
                  && (tcp?["rst"] as? Int) == 1
                  && (tcp?["retransmissions"] as? Int) == 1
                  && (dns?["queries"] as? Int) == 2
                  && (dns?["failed"] as? Int) == 1
                  && (dns?["unanswered"] as? Int) == 1
                  && (topSNI?.first?["sni"] as? String) == "api.example.com",
                  "flame_pcap_analyze (swift-fallback) detects TCP retrans/RST, TLS SNI, DNS failed/unanswered")

            let analyzeAuto = try client.callTool(id: 20, name: "flame_pcap_analyze", arguments: ["path": pcapPath])
            check(!analyzeAuto.isError && (analyzeAuto.payload["totalPackets"] as? Int) == 7,
                  "flame_pcap_analyze (auto engine: \(analyzeAuto.payload["engine"] ?? "?")) succeeds")

            // 10. Wrong secret returns 401 error cleanly
            let badClient = try MCPProcessClient(binaryPath: mcpBin, apiURL: apiURL, secret: "wrong-secret")
            defer { badClient.close() }
            let unauth = try badClient.callTool(id: 21, name: "flame_status")
            check(unauth.isError && ((unauth.payload["error"] as? String)?.contains("401") == true),
                  "wrong secret surfaces 401 Unauthorized error")

            print("ALL FLAME MCP E2E TESTS PASSED")
        } catch {
            fputs("FAIL: uncaught error: \(error)\n", stderr)
            exit(1)
        }
    }
}
