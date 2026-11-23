import Foundation

/// MITM 脚本引擎（QuickJS）的 Swift 封装。
///
/// 请求/响应脚本各用一个独立 runtime：脚本之间不共享全局状态，互不污染。
/// 所有调用走一条串行队列；引擎内部有内存上限与 CPU 时限（见 sdp_js.c）。
/// 初始化失败/脚本报错时返回 nil，调用方保持原请求/响应不变（fail-open，
/// 但会记一条日志，不做静默）。
final class MITMScriptEngine: @unchecked Sendable {
    struct Request {
        var url: String
        var method: String
        var headers: [String: String]
    }

    struct Response {
        var status: Int
        var headers: [String: String]
    }

    private let queue = DispatchQueue(label: "com.alick.sdp.mitm.script")
    private var requestRuntime: OpaquePointer?
    private var responseRuntime: OpaquePointer?
    private let log: (String) -> Void

    init(requestSource: String, responseSource: String,
         log: @escaping (String) -> Void) {
        self.log = log
        if !requestSource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            requestRuntime = Self.makeRuntime(requestSource, name: "请求", log: log)
        }
        if !responseSource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            responseRuntime = Self.makeRuntime(responseSource, name: "响应", log: log)
        }
    }

    deinit {
        if let requestRuntime { SDPJSFree(requestRuntime) }
        if let responseRuntime { SDPJSFree(responseRuntime) }
    }

    var isActive: Bool {
        requestRuntime != nil || responseRuntime != nil
    }

    func processRequest(_ context: Request) -> Request? {
        guard let runtime = requestRuntime else { return nil }
        var result: Request?
        queue.sync {
            guard let obj = Self.call(runtime, "processRequest",
                                      object: [
                                        "url": context.url,
                                        "method": context.method,
                                        "headers": context.headers,
                                      ], log: log) else { return }
            guard let url = obj["url"] as? String,
                  let method = obj["method"] as? String,
                  let headers = obj["headers"] as? [String: Any] else {
                log("MITM 脚本 processRequest 返回的对象字段不完整，忽略")
                return
            }
            var normalized: [String: String] = [:]
            for (key, value) in headers {
                guard let text = value as? String else {
                    log("MITM 脚本 header「\(key)」不是字符串，忽略该脚本结果")
                    return
                }
                normalized[key] = text
            }
            result = Request(url: url, method: method, headers: normalized)
        }
        return result
    }

    func processResponse(_ context: Response) -> Response? {
        guard let runtime = responseRuntime else { return nil }
        var result: Response?
        queue.sync {
            guard let obj = Self.call(runtime, "processResponse",
                                      object: [
                                        "status": context.status,
                                        "headers": context.headers,
                                      ], log: log) else { return }
            guard let status = obj["status"] as? Int,
                  let headers = obj["headers"] as? [String: Any] else {
                log("MITM 脚本 processResponse 返回的对象字段不完整，忽略")
                return
            }
            var normalized: [String: String] = [:]
            for (key, value) in headers {
                guard let text = value as? String else {
                    log("MITM 脚本响应头「\(key)」不是字符串，忽略该脚本结果")
                    return
                }
                normalized[key] = text
            }
            result = Response(status: status, headers: normalized)
        }
        return result
    }

    private static func makeRuntime(_ source: String, name: String,
                                    log: (String) -> Void) -> OpaquePointer? {
        var error: UnsafeMutablePointer<CChar>?
        let runtime = SDPJSCreate(source, 8 * 1024 * 1024, 0.1, &error)
        if let runtime { return runtime }
        let message = error.map { value -> String in
            defer { SDPJSFreeString(value) }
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
        guard let raw = SDPJSCallJSON(runtime, function, text, &error) else {
            let message = error.map { value -> String in
                defer { SDPJSFreeString(value) }
                return String(cString: value)
            } ?? "unknown"
            log("MITM 脚本 \(function) 执行失败：\(message)")
            return nil
        }
        defer { SDPJSFreeString(raw) }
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
