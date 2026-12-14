import Foundation

/// MITM 脚本引擎（QuickJS）的 Swift 封装。
///
/// 请求/响应脚本各用一个独立 runtime：脚本之间不共享全局状态，互不污染。
/// 所有调用走一条串行队列；引擎内部有内存上限与 CPU 时限（见 flame_js.c）。
/// 初始化失败/脚本报错时返回 nil，调用方保持原请求/响应不变（fail-open，
/// 但会记一条日志，不做静默）。
final class MITMScriptEngine: @unchecked Sendable {
    /// 脚本可读写的文本正文上限：512 KiB（UTF-8）。
    static let maxBodyBytes = 512 * 1024

    struct Request {
        var url: String
        var method: String
        var headers: [String: String]
        /// 仅文本类、≤ 512 KiB 且为合法 UTF-8 时开放读写；nil 表示未提供或未改动。
        var body: String? = nil
    }

    struct Response {
        var status: Int
        var headers: [String: String]
        /// 仅文本类、≤ 512 KiB 且为合法 UTF-8 时开放读写；nil 表示未提供或未改动。
        var body: String? = nil
    }

    private let requestQueue = DispatchQueue(label: "com.alick.flame.mitm.script.req")
    private let responseQueue = DispatchQueue(label: "com.alick.flame.mitm.script.resp")
    private var requestRuntime: OpaquePointer?
    private var responseRuntime: OpaquePointer?
    private let log: @Sendable (String) -> Void

    init(requestSource: String, responseSource: String,
         log: @escaping @Sendable (String) -> Void) {
        self.log = log
        if !requestSource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            requestRuntime = Self.makeRuntime(requestSource, name: "请求", log: log)
        }
        if !responseSource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            responseRuntime = Self.makeRuntime(responseSource, name: "响应", log: log)
        }
    }

    deinit {
        if let requestRuntime { FlameJSFree(requestRuntime) }
        if let responseRuntime { FlameJSFree(responseRuntime) }
    }

    var isActive: Bool {
        requestRuntime != nil || responseRuntime != nil
    }

    var hasRequestScript: Bool { requestRuntime != nil }
    var hasResponseScript: Bool { responseRuntime != nil }

    /// 判断解码后的正文是否符合脚本 `ctx.body` 读写条件（文本类、≤ 512 KiB、合法 UTF-8）。
    static func scriptableTextBody(from data: Data, contentType: String?) -> String? {
        guard data.count <= maxBodyBytes else { return nil }
        if let ct = contentType, !ct.isEmpty {
            let mime = ct.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let textual = mime.hasPrefix("text/")
                || mime.contains("json")
                || mime.contains("xml")
                || mime.contains("javascript")
                || mime.contains("ecmascript")
                || mime.contains("x-www-form-urlencoded")
                || mime.contains("graphql")
                || mime.contains("yaml")
                || mime.contains("csv")
            guard textual else { return nil }
        } else if !data.isEmpty {
            // 无 Content-Type 时拒绝含 NUL 字节的二进制载荷
            if data.prefix(512).contains(0) { return nil }
        }
        return String(data: data, encoding: .utf8)
    }

    func processRequest(_ context: Request) -> Request? {
        guard let runtime = requestRuntime else { return nil }
        return requestQueue.sync {
            Self.runRequestSync(runtime: runtime, context: context, log: log)
        }
    }

    func processRequestAsync(_ context: Request) async -> Request? {
        guard let runtime = requestRuntime else { return nil }
        let logger = log
        return await withCheckedContinuation { continuation in
            requestQueue.async {
                let res = Self.runRequestSync(runtime: runtime, context: context, log: logger)
                continuation.resume(returning: res)
            }
        }
    }

    func processResponse(_ context: Response) -> Response? {
        guard let runtime = responseRuntime else { return nil }
        return responseQueue.sync {
            Self.runResponseSync(runtime: runtime, context: context, log: log)
        }
    }

    func processResponseAsync(_ context: Response) async -> Response? {
        guard let runtime = responseRuntime else { return nil }
        let logger = log
        return await withCheckedContinuation { continuation in
            responseQueue.async {
                let res = Self.runResponseSync(runtime: runtime, context: context, log: logger)
                continuation.resume(returning: res)
            }
        }
    }

    private static func runRequestSync(runtime: OpaquePointer, context: Request,
                                       log: (String) -> Void) -> Request? {
        var payload: [String: Any] = [
            "url": context.url,
            "method": context.method,
            "headers": context.headers,
        ]
        if let body = context.body {
            payload["body"] = body
        }
        guard let obj = Self.call(runtime, "processRequest",
                                  object: payload, log: log) else { return nil }
        guard let url = obj["url"] as? String,
              let method = obj["method"] as? String,
              let headers = obj["headers"] as? [String: Any] else {
            log("MITM 脚本 processRequest 返回的对象字段不完整，忽略")
            return nil
        }
        var normalized: [String: String] = [:]
        for (key, value) in headers {
            guard let text = value as? String else {
                log("MITM 脚本 header「\(key)」不是字符串，忽略该脚本结果")
                return nil
            }
            normalized[key] = text
        }
        var outBody: String? = nil
        if let returnedBody = obj["body"] as? String {
            if returnedBody.utf8.count <= Self.maxBodyBytes {
                outBody = returnedBody
            } else {
                log("MITM 脚本 processRequest 返回的 body 超过 512 KiB，丢弃该脚本结果")
                return nil
            }
        }
        return Request(url: url, method: method, headers: normalized, body: outBody)
    }

    private static func runResponseSync(runtime: OpaquePointer, context: Response,
                                        log: (String) -> Void) -> Response? {
        var payload: [String: Any] = [
            "status": context.status,
            "headers": context.headers,
        ]
        if let body = context.body {
            payload["body"] = body
        }
        guard let obj = Self.call(runtime, "processResponse",
                                  object: payload, log: log) else { return nil }
        guard let status = obj["status"] as? Int,
              let headers = obj["headers"] as? [String: Any] else {
            log("MITM 脚本 processResponse 返回的对象字段不完整，忽略")
            return nil
        }
        guard (100...599).contains(status) else {
            log("MITM 脚本响应 status \(status) 越界，丢弃该脚本结果")
            return nil
        }
        var normalized: [String: String] = [:]
        for (key, value) in headers {
            guard let text = value as? String else {
                log("MITM 脚本响应头「\(key)」不是字符串，忽略该脚本结果")
                return nil
            }
            normalized[key] = text
        }
        var outBody: String? = nil
        if let returnedBody = obj["body"] as? String {
            if returnedBody.utf8.count <= Self.maxBodyBytes {
                outBody = returnedBody
            } else {
                log("MITM 脚本 processResponse 返回的 body 超过 512 KiB，丢弃该脚本结果")
                return nil
            }
        }
        return Response(status: status, headers: normalized, body: outBody)
    }

    private static func makeRuntime(_ source: String, name: String,
                                    log: (String) -> Void) -> OpaquePointer? {
        var error: UnsafeMutablePointer<CChar>?
        let runtime = FlameJSCreate(source, 8 * 1024 * 1024, 0.1, &error)
        if let runtime { return runtime }
        let message = error.map { value -> String in
            defer { FlameJSFreeString(value) }
            return String(cString: value)
        } ?? "unknown"
        log("MITM \(name)脚本加载失败：\(message)")
        return nil
    }

    private static func call(_ runtime: OpaquePointer, _ function: String,
                             object: [String: Any],
                             log: (String) -> Void) -> [String: Any]? {
        guard let json = try? JSONSerialization.data(withJSONObject: object,
                                                     options: []),
              let text = String(data: json, encoding: .utf8) else {
            log("MITM 脚本参数编码失败")
            return nil
        }
        var error: UnsafeMutablePointer<CChar>?
        guard let raw = FlameJSCallJSON(runtime, function, text, &error) else {
            let message = error.map { value -> String in
                defer { FlameJSFreeString(value) }
                return String(cString: value)
            } ?? "unknown"
            log("MITM 脚本 \(function) 执行失败：\(message)")
            return nil
        }
        defer { FlameJSFreeString(raw) }
        let output = String(cString: raw)
        guard let data = output.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data)
                as? [String: Any] else {
            log("MITM 脚本 \(function) 返回值不是 JSON 对象")
            return nil
        }
        return parsed
    }
}
