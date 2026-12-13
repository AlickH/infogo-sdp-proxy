import Foundation

/// Flame stdio MCP 服务入口（JSON-RPC 2.0 over stdin/stdout，日志仅输出到 stderr）。
final class FlameMCPServer {
    private let client: FlameAPIClient
    private let appClient: FlameAPIClient

    init(client: FlameAPIClient, appClient: FlameAPIClient) {
        self.client = client
        self.appClient = appClient
    }

    func runLoop() {
        while let line = readLine(strippingNewline: true) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            guard let data = trimmed.data(using: .utf8),
                  let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                writeMessage(MCPProtocol.jsonRPCError(id: nil, code: -32700, message: "Parse error"))
                continue
            }
            if let reply = handleRequest(obj) {
                writeMessage(reply)
            }
        }
    }

    private func writeMessage(_ obj: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
              let line = String(data: data, encoding: .utf8) else {
            return
        }
        let out = line + "\n"
        if let bytes = out.data(using: .utf8) {
            FileHandle.standardOutput.write(bytes)
        }
        fflush(stdout)
    }

    private func handleRequest(_ req: [String: Any]) -> [String: Any]? {
        let id = req["id"]
        guard let method = req["method"] as? String else {
            return id == nil ? nil : MCPProtocol.jsonRPCError(id: id, code: -32600, message: "Invalid Request: missing method")
        }
        let params = (req["params"] as? [String: Any]) ?? [:]

        // JSON-RPC Notification（无 id）：不返回响应
        if id == nil {
            return nil
        }
        let reqID = id!

        switch method {
        case "initialize":
            let requestedVersion = params["protocolVersion"] as? String
            let negotiated: String
            if let requestedVersion, MCPProtocol.supportedProtocolVersions.contains(requestedVersion) {
                negotiated = requestedVersion
            } else {
                negotiated = MCPProtocol.supportedProtocolVersions[0]
            }
            return MCPProtocol.jsonRPCSuccess(id: reqID, result: [
                "protocolVersion": negotiated,
                "capabilities": [
                    "tools": ["listChanged": false],
                ],
                "serverInfo": [
                    "name": MCPProtocol.serverName,
                    "version": MCPProtocol.serverVersion,
                ],
            ])

        case "ping":
            return MCPProtocol.jsonRPCSuccess(id: reqID, result: [:])

        case "tools/list":
            return MCPProtocol.jsonRPCSuccess(id: reqID, result: [
                "tools": MCPProtocol.toolDefinitions(),
            ])

        case "tools/call":
            guard let name = params["name"] as? String, !name.isEmpty else {
                return MCPProtocol.jsonRPCError(id: reqID, code: -32602, message: "Missing tool name")
            }
            let args = (params["arguments"] as? [String: Any]) ?? [:]
            let result = dispatchTool(name: name, args: args)
            return MCPProtocol.jsonRPCSuccess(id: reqID, result: result)

        default:
            return MCPProtocol.jsonRPCError(id: reqID, code: -32601, message: "Method not found: \(method)")
        }
    }

    private func dispatchTool(name: String, args: [String: Any]) -> [String: Any] {
        do {
            let output: Any
            switch name {
            case "flame_status":
                output = try handleStatus()
            case "flame_connections":
                output = try client.get("/connections")
            case "flame_list_transactions":
                output = try handleListTransactions(args)
            case "flame_get_transaction":
                output = try handleGetTransaction(args)
            case "flame_capture_control":
                output = try handleCaptureControl(args)
            case "flame_list_sessions":
                output = try client.get("/mitm/sessions")
            case "flame_search_session":
                output = try handleSearchSession(args)
            case "flame_list_rewrites":
                output = try client.get("/mitm/rewrites")
            case "flame_manage_rewrite":
                output = try handleManageRewrite(args)
            case "flame_manage_script":
                output = try handleManageScript(args)
            case "flame_pcap_control":
                output = try handlePcapControl(args)
            case "flame_pcap_analyze":
                output = try handlePcapAnalyze(args)
            case "flame_set_mode":
                output = try handleSetMode(args)
            case "flame_proxies":
                output = try handleProxies(args)
            case "flame_select_proxy":
                output = try handleSelectProxy(args)
            case "flame_test_delay":
                output = try handleTestDelay(args)
            case "flame_list_rules":
                output = try handleListRules(args)
            case "flame_close_connections":
                output = try handleCloseConnections(args)
            case "flame_tunnel_control":
                output = try handleTunnelControl(args)
            case "flame_profiles":
                output = try handleProfiles(args)
            case "flame_manage_rule":
                output = try handleManageRule(args)
            case "flame_general_settings":
                output = try handleGeneralSettings(args)
            default:
                return MCPProtocol.toolResult(object: ["error": "未知工具：\(name)"], isError: true)
            }
            return MCPProtocol.toolResult(object: output, isError: false)
        } catch {
            return MCPProtocol.toolResult(object: ["error": error.localizedDescription], isError: true)
        }
    }

    // MARK: - 12 个工具处理器

    private func handleStatus() throws -> [String: Any] {
        let configs = try client.get("/configs")
        let mitm = try client.get("/mitm/status")
        let pcap = try client.get("/pcap/status")
        return [
            "configs": configs,
            "mitm": mitm,
            "pcap": pcap,
        ]
    }

    private func handleListTransactions(_ args: [String: Any]) throws -> [String: Any] {
        var q: [String: String] = [:]
        if let limit = intArg(args, "limit") { q["limit"] = String(limit) }
        if let host = stringArg(args, "host") { q["host"] = host }
        if let method = stringArg(args, "method") { q["method"] = method }
        if let status = stringArg(args, "status") { q["status"] = status }
        if let search = stringArg(args, "search") { q["search"] = search }
        if let rev = intArg(args, "since_revision") { q["since_revision"] = String(rev) }
        return try client.get("/mitm/transactions", query: q)
    }

    private func handleGetTransaction(_ args: [String: Any]) throws -> [String: Any] {
        guard let id = stringArg(args, "id"), !id.isEmpty else {
            throw ToolValidationError("缺少必填参数 id")
        }
        var q: [String: String] = [:]
        if let maxBytes = intArg(args, "max_body_bytes") { q["max_body_bytes"] = String(maxBytes) }
        if let decode = boolArg(args, "decode") { q["decode"] = decode ? "true" : "false" }
        let encodedID = FlameAPIClient.percentEncodePathSegment(id)
        return try client.get("/mitm/transactions/\(encodedID)", query: q)
    }

    private func handleCaptureControl(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（start 或 stop）")
        }
        switch action {
        case "start":
            var body: [String: Any] = [:]
            if let dur = intArg(args, "max_duration") { body["max_duration"] = dur }
            if let bytes = intArg(args, "max_bytes") { body["max_bytes"] = bytes }
            if let reqs = intArg(args, "max_requests") { body["max_requests"] = reqs }
            return try client.post("/mitm/capture/start", body: body)
        case "stop":
            return try client.post("/mitm/capture/stop", body: [:])
        default:
            throw ToolValidationError("不支持的 action：\(action)，仅支持 start 或 stop")
        }
    }

    private func handleSearchSession(_ args: [String: Any]) throws -> [String: Any] {
        guard let session = stringArg(args, "session"), !session.isEmpty else {
            throw ToolValidationError("缺少必填参数 session")
        }
        let encSession = FlameAPIClient.percentEncodePathSegment(session)
        if let seq = intArg(args, "seq") {
            var q: [String: String] = [:]
            if let maxBytes = intArg(args, "max_body_bytes") { q["max_body_bytes"] = String(maxBytes) }
            if let decode = boolArg(args, "decode") { q["decode"] = decode ? "true" : "false" }
            return try client.get("/mitm/sessions/\(encSession)/records/\(seq)", query: q)
        }
        var q: [String: String] = [:]
        if let limit = intArg(args, "limit") { q["limit"] = String(limit) }
        if let offset = intArg(args, "offset") { q["offset"] = String(offset) }
        if let host = stringArg(args, "host") { q["host"] = host }
        if let method = stringArg(args, "method") { q["method"] = method }
        if let status = stringArg(args, "status") { q["status"] = status }
        if let search = stringArg(args, "search") { q["search"] = search }
        return try client.get("/mitm/sessions/\(encSession)/records", query: q)
    }

    private func handleManageRewrite(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（create / toggle / update / delete）")
        }
        switch action {
        case "create":
            guard let kind = stringArg(args, "kind"),
                  let match = stringArg(args, "match"),
                  let replace = stringArg(args, "replace") else {
                throw ToolValidationError("create 操作缺少必填字段：kind、match、replace")
            }
            var body: [String: Any] = [
                "kind": kind,
                "match": match,
                "replace": replace,
                "enabled": boolArg(args, "enabled") ?? true,
            ]
            if let id = stringArg(args, "id") { body["id"] = id }
            if let hosts = args["hosts"] as? [String] { body["hosts"] = hosts }
            if let code = intArg(args, "status_code") { body["status-code"] = code }
            if let headers = args["response_headers"] as? [String] { body["response-headers"] = headers }
            if let comment = stringArg(args, "comment") { body["comment"] = comment }
            if let ops = args["graphql_operations"] as? [String] { body["graphql-operations"] = ops }
            return try client.post("/mitm/rewrites", body: body)

        case "toggle", "update":
            guard let id = stringArg(args, "id"), !id.isEmpty else {
                throw ToolValidationError("\(action) 操作缺少必填参数 id")
            }
            var body: [String: Any] = [:]
            if let enabled = boolArg(args, "enabled") { body["enabled"] = enabled }
            if let kind = stringArg(args, "kind") { body["kind"] = kind }
            if let match = stringArg(args, "match") { body["match"] = match }
            if let replace = stringArg(args, "replace") { body["replace"] = replace }
            if let hosts = args["hosts"] as? [String] { body["hosts"] = hosts }
            if let code = intArg(args, "status_code") { body["status-code"] = code }
            if let headers = args["response_headers"] as? [String] { body["response-headers"] = headers }
            if let comment = stringArg(args, "comment") { body["comment"] = comment }
            if let ops = args["graphql_operations"] as? [String] { body["graphql-operations"] = ops }
            if body.isEmpty {
                throw ToolValidationError("\(action) 操作至少需要提供一个待更新字段（如 enabled）")
            }
            let encID = FlameAPIClient.percentEncodePathSegment(id)
            return try client.patch("/mitm/rewrites/\(encID)", body: body)

        case "delete":
            guard let id = stringArg(args, "id"), !id.isEmpty else {
                throw ToolValidationError("delete 操作缺少必填参数 id")
            }
            let encID = FlameAPIClient.percentEncodePathSegment(id)
            let status = try client.delete("/mitm/rewrites/\(encID)")
            return ["deleted": true, "id": id, "status": status]

        default:
            throw ToolValidationError("不支持的 action：\(action)")
        }
    }

    private func handleManageScript(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（get / update / disable）")
        }
        switch action {
        case "get":
            return try client.get("/mitm/scripts")
        case "disable":
            return try client.patch("/mitm/scripts", body: ["enabled": false])
        case "update":
            var body: [String: Any] = [:]
            if let enabled = boolArg(args, "enabled") { body["enabled"] = enabled }
            if let req = stringArg(args, "request_script") { body["requestScript"] = req }
            if let resp = stringArg(args, "response_script") { body["responseScript"] = resp }
            return try client.patch("/mitm/scripts", body: body)
        default:
            throw ToolValidationError("不支持的 action：\(action)")
        }
    }

    private func handlePcapControl(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（start / stop / status / list）")
        }
        switch action {
        case "status":
            return try client.get("/pcap/status")
        case "list":
            return try client.get("/pcap/files")
        case "start":
            var body: [String: Any] = [:]
            if let dur = intArg(args, "max_duration") { body["max_duration"] = dur }
            if let bytes = intArg(args, "max_bytes") { body["max_bytes"] = bytes }
            return try client.post("/pcap/start", body: body)
        case "stop":
            return try client.post("/pcap/stop", body: [:])
        default:
            throw ToolValidationError("不支持的 action：\(action)")
        }
    }

    private func handlePcapAnalyze(_ args: [String: Any]) throws -> [String: Any] {
        let topN = intArg(args, "top_n") ?? 10
        let forceSwift = boolArg(args, "force_swift") ?? false

        if let path = stringArg(args, "path"), !path.isEmpty {
            return try PcapAnalyzer.analyze(filePath: path, topN: topN, forceSwift: forceSwift)
        }
        if let file = stringArg(args, "file"), !file.isEmpty {
            if file.contains("/") {
                return try PcapAnalyzer.analyze(filePath: file, topN: topN, forceSwift: forceSwift)
            }
            let listing = try client.get("/pcap/files")
            let files = (listing["files"] as? [[String: Any]]) ?? []
            if let matched = files.first(where: { ($0["name"] as? String) == file }),
               let resolvedPath = matched["path"] as? String {
                return try PcapAnalyzer.analyze(filePath: resolvedPath, topN: topN, forceSwift: forceSwift)
            }
            throw ToolValidationError("在 Flame PCAP 目录中未找到文件：\(file)")
        }
        throw ToolValidationError("请提供 path（绝对路径）或 file（文件名）参数")
    }

    // MARK: - 整机与代理控制工具处理器

    private func handleSetMode(_ args: [String: Any]) throws -> [String: Any] {
        var body: [String: Any] = [:]
        if let mode = stringArg(args, "mode") { body["mode"] = mode }
        if let logLevel = stringArg(args, "log_level") { body["log-level"] = logLevel }
        if let takeover = stringArg(args, "takeover") { body["takeover"] = takeover }
        if let fake6 = boolArg(args, "fake_ip6") { body["fake-ip6"] = fake6 }
        if body.isEmpty {
            throw ToolValidationError("请至少提供 mode、log_level、takeover 或 fake_ip6 之一")
        }
        _ = try client.patch("/configs", body: body)
        return try client.get("/configs")
    }

    private func handleProxies(_ args: [String: Any]) throws -> [String: Any] {
        if let name = stringArg(args, "name"), !name.isEmpty {
            let enc = FlameAPIClient.percentEncodePathSegment(name)
            return try client.get("/proxies/\(enc)")
        }
        return try client.get("/proxies")
    }

    private func handleSelectProxy(_ args: [String: Any]) throws -> [String: Any] {
        guard let group = stringArg(args, "group"), !group.isEmpty,
              let member = stringArg(args, "member"), !member.isEmpty else {
            throw ToolValidationError("缺少必填参数 group 或 member")
        }
        let enc = FlameAPIClient.percentEncodePathSegment(group)
        let (status, _) = try client.put("/proxies/\(enc)", body: ["name": member])
        return ["ok": true, "group": group, "selected": member, "status": status]
    }

    private func handleTestDelay(_ args: [String: Any]) throws -> [String: Any] {
        guard let name = stringArg(args, "name"), !name.isEmpty else {
            throw ToolValidationError("缺少必填参数 name")
        }
        var q: [String: String] = [:]
        if let url = stringArg(args, "url"), !url.isEmpty { q["url"] = url }
        if let timeout = intArg(args, "timeout_ms") { q["timeout"] = String(timeout) }
        if boolArg(args, "udp") == true { q["udp"] = "true" }
        let enc = FlameAPIClient.percentEncodePathSegment(name)
        var res = try client.get("/proxies/\(enc)/delay", query: q)
        res["name"] = name
        return res
    }

    private func handleListRules(_ args: [String: Any]) throws -> [String: Any] {
        let resp = try client.get("/rules")
        let all = (resp["rules"] as? [[String: Any]]) ?? []
        let search = stringArg(args, "search")?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        let limit = max(1, intArg(args, "limit") ?? 100)
        let filtered: [[String: Any]]
        if search.isEmpty {
            filtered = all
        } else {
            filtered = all.filter { item in
                let t = (item["type"] as? String)?.lowercased() ?? ""
                let p = (item["payload"] as? String)?.lowercased() ?? ""
                let px = (item["proxy"] as? String)?.lowercased() ?? ""
                return t.contains(search) || p.contains(search) || px.contains(search)
            }
        }
        return [
            "total": all.count,
            "matched": filtered.count,
            "returned": min(filtered.count, limit),
            "rules": Array(filtered.prefix(limit)),
        ]
    }

    private func handleCloseConnections(_ args: [String: Any]) throws -> [String: Any] {
        if let id = stringArg(args, "id"), !id.isEmpty {
            let enc = FlameAPIClient.percentEncodePathSegment(id)
            let status = try client.delete("/connections/\(enc)")
            return ["ok": true, "closed_id": id, "status": status]
        }
        if boolArg(args, "all") == true {
            let status = try client.delete("/connections")
            return ["ok": true, "closed_all": true, "status": status]
        }
        throw ToolValidationError("请指定连接 id，或显式传 all: true 断开全部连接")
    }

    private func handleTunnelControl(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（status / start / stop / restart）")
        }
        if action == "status" {
            return try appClient.get("/app/tunnel")
        }
        return try appClient.post("/app/tunnel", body: ["action": action])
    }

    private func handleProfiles(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（list / switch / update_subscription）")
        }
        switch action {
        case "list":
            return try appClient.get("/app/profiles")
        case "switch":
            var body: [String: Any] = [:]
            if let id = stringArg(args, "id") { body["id"] = id }
            if let name = stringArg(args, "name") { body["name"] = name }
            if body.isEmpty {
                throw ToolValidationError("switch 操作请提供 id 或 name")
            }
            return try appClient.post("/app/profiles/switch", body: body)
        case "update_subscription":
            var body: [String: Any] = [:]
            if let id = stringArg(args, "id") { body["id"] = id }
            if let rp = boolArg(args, "refresh_providers") { body["refresh_providers"] = rp }
            return try appClient.post("/app/profiles/update-subscription", body: body)
        default:
            throw ToolValidationError("不支持的 action：\(action)")
        }
    }

    private func handleManageRule(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（list / add / update / toggle / delete）")
        }
        if action == "list" {
            return try appClient.get("/app/rules")
        }
        var body: [String: Any] = ["action": action]
        if let rule = stringArg(args, "rule") { body["rule"] = rule }
        if let idx = intArg(args, "index") { body["index"] = idx }
        if let pos = stringArg(args, "position") { body["position"] = pos }
        if let en = boolArg(args, "enabled") { body["enabled"] = en }
        return try appClient.post("/app/rules", body: body)
    }

    private func handleGeneralSettings(_ args: [String: Any]) throws -> [String: Any] {
        guard let action = stringArg(args, "action")?.lowercased() else {
            throw ToolValidationError("缺少必填参数 action（get / update）")
        }
        switch action {
        case "get":
            return try appClient.get("/app/general")
        case "update":
            guard let settings = args["settings"] as? [String: Any], !settings.isEmpty else {
                throw ToolValidationError("update 操作需要提供非空的 settings 对象")
            }
            return try appClient.patch("/app/general", body: settings)
        default:
            throw ToolValidationError("不支持的 action：\(action)")
        }
    }

    // MARK: - 参数读取辅助

    private func stringArg(_ args: [String: Any], _ key: String) -> String? {
        args[key] as? String
    }

    private func intArg(_ args: [String: Any], _ key: String) -> Int? {
        if let i = args[key] as? Int { return i }
        if let n = args[key] as? NSNumber { return n.intValue }
        if let s = args[key] as? String { return Int(s) }
        return nil
    }

    private func boolArg(_ args: [String: Any], _ key: String) -> Bool? {
        if let b = args[key] as? Bool { return b }
        if let s = args[key] as? String {
            let l = s.lowercased()
            if l == "true" || l == "1" { return true }
            if l == "false" || l == "0" { return false }
        }
        return nil
    }
}

private struct ToolValidationError: Error, LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// MARK: - CLI 参数解析与入口

private func deriveAppAPIURL(from neURLString: String) -> String {
    guard let url = URL(string: neURLString), let port = url.port, port > 0, port < 65535 else {
        return "http://127.0.0.1:9091"
    }
    return "http://127.0.0.1:\(port + 1)"
}

private func parseOptions() -> (apiURL: String, appAPIURL: String, secret: String) {
    let env = ProcessInfo.processInfo.environment
    var apiURL = env["FLAME_API_URL"] ?? "http://127.0.0.1:9090"
    var appAPIURL = env["FLAME_APP_API_URL"] ?? ""
    var secret = env["FLAME_API_SECRET"] ?? ""

    let args = Array(CommandLine.arguments.dropFirst())
    var i = 0
    while i < args.count {
        let arg = args[i]
        if arg == "--api-url", i + 1 < args.count {
            apiURL = args[i + 1]
            i += 2
        } else if arg.hasPrefix("--api-url=") {
            apiURL = String(arg.dropFirst("--api-url=".count))
            i += 1
        } else if arg == "--app-api-url", i + 1 < args.count {
            appAPIURL = args[i + 1]
            i += 2
        } else if arg.hasPrefix("--app-api-url=") {
            appAPIURL = String(arg.dropFirst("--app-api-url=".count))
            i += 1
        } else if arg == "--secret", i + 1 < args.count {
            secret = args[i + 1]
            i += 2
        } else if arg.hasPrefix("--secret=") {
            secret = String(arg.dropFirst("--secret=".count))
            i += 1
        } else if arg == "--version" || arg == "-v" {
            print("\(MCPProtocol.serverName) \(MCPProtocol.serverVersion)")
            exit(0)
        } else if arg == "--help" || arg == "-h" {
            let usage = """
            Usage: flame-mcp [--api-url http://127.0.0.1:9090] [--app-api-url http://127.0.0.1:9091] [--secret <token>]
            Environment: FLAME_API_URL, FLAME_APP_API_URL, FLAME_API_SECRET
            """
            fputs(usage + "\n", stderr)
            exit(0)
        } else {
            i += 1
        }
    }
    if appAPIURL.isEmpty {
        appAPIURL = deriveAppAPIURL(from: apiURL)
    }
    return (apiURL, appAPIURL, secret)
}

let opts = parseOptions()
do {
    let client = try FlameAPIClient(apiURLString: opts.apiURL, secret: opts.secret)
    let appClient = try FlameAPIClient(apiURLString: opts.appAPIURL, secret: opts.secret, timeoutSeconds: 30)
    let server = FlameMCPServer(client: client, appClient: appClient)
    server.runLoop()
} catch {
    fputs("flame-mcp startup error: \(error.localizedDescription)\n", stderr)
    exit(1)
}
