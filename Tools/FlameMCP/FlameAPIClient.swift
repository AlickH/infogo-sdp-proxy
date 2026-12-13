import Foundation

/// 与 Flame NE `ExternalController` 通信的轻量本地 HTTP 客户端（仅依赖 Foundation）。
final class FlameAPIClient: @unchecked Sendable {
    let baseURL: URL
    let secret: String
    private let session: URLSession

    enum APIError: Error, LocalizedError {
        case invalidURL(String)
        case connectionFailed(String)
        case unauthorized
        case httpError(status: Int, message: String)
        case invalidResponse(String)

        var errorDescription: String? {
            switch self {
            case .invalidURL(let s):
                return "无效的 Flame API 地址：\(s)"
            case .connectionFailed(let detail):
                return "无法连接 Flame 外部控制 API（\(detail)）。请确认 Flame 已运行，并在「通用 → HTTP API 控制」中开启监听（默认 127.0.0.1:9090）。"
            case .unauthorized:
                return "Flame API 鉴权失败（401 Unauthorized）。请检查 --secret 或环境变量 FLAME_API_SECRET 是否与 Flame 设置中的 external-controller secret 一致。"
            case .httpError(let status, let message):
                return "Flame API 返回 HTTP \(status)：\(message)"
            case .invalidResponse(let detail):
                return "无法解析 Flame API 响应：\(detail)"
            }
        }
    }

    init(apiURLString: String, secret: String, timeoutSeconds: TimeInterval = 15) throws {
        var trimmed = apiURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") && trimmed.count > 1 {
            trimmed.removeLast()
        }
        guard let url = URL(string: trimmed), url.scheme != nil, url.host != nil else {
            throw APIError.invalidURL(apiURLString)
        }
        self.baseURL = url
        self.secret = secret
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeoutSeconds
        cfg.timeoutIntervalForResource = timeoutSeconds
        // 本地回环直连，不走系统代理以免自回环
        cfg.connectionProxyDictionary = [:]
        self.session = URLSession(configuration: cfg)
    }

    func request(
        method: String,
        path: String,
        query: [String: String] = [:],
        jsonBody: [String: Any]? = nil
    ) throws -> (status: Int, json: Any?) {
        var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)
        let cleanPath = path.hasPrefix("/") ? path : "/" + path
        let basePath = components?.percentEncodedPath ?? ""
        components?.percentEncodedPath = basePath + cleanPath
        if !query.isEmpty {
            components?.queryItems = query.keys.sorted().compactMap { key in
                guard let val = query[key], !val.isEmpty else { return nil }
                return URLQueryItem(name: key, value: val)
            }
        }
        guard let url = components?.url else {
            throw APIError.invalidURL(baseURL.absoluteString + cleanPath)
        }

        var req = URLRequest(url: url)
        req.httpMethod = method.uppercased()
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if !secret.isEmpty {
            req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        }
        if let jsonBody {
            req.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: jsonBody, options: [])
        }

        let sem = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var responseData: Data?
        nonisolated(unsafe) var httpResponse: HTTPURLResponse?
        nonisolated(unsafe) var transportError: Error?

        let task = session.dataTask(with: req) { data, resp, err in
            responseData = data
            httpResponse = resp as? HTTPURLResponse
            transportError = err
            sem.signal()
        }
        task.resume()
        sem.wait()

        if let err = transportError {
            throw APIError.connectionFailed(err.localizedDescription)
        }
        guard let http = httpResponse else {
            throw APIError.invalidResponse("缺少 HTTP 响应")
        }

        let status = http.statusCode
        if status == 401 {
            throw APIError.unauthorized
        }

        let data = responseData ?? Data()
        let parsed: Any? = data.isEmpty ? nil : (try? JSONSerialization.jsonObject(with: data))

        if status >= 400 {
            let msg = (parsed as? [String: Any])?["message"] as? String
                ?? String(data: data, encoding: .utf8)
                ?? HTTPURLResponse.localizedString(forStatusCode: status)
            throw APIError.httpError(status: status, message: msg)
        }
        return (status, parsed)
    }

    func get(_ path: String, query: [String: String] = [:]) throws -> [String: Any] {
        let (_, json) = try request(method: "GET", path: path, query: query)
        if let dict = json as? [String: Any] {
            return dict
        }
        return [:]
    }

    func post(_ path: String, body: [String: Any]? = nil) throws -> [String: Any] {
        let (_, json) = try request(method: "POST", path: path, jsonBody: body)
        return (json as? [String: Any]) ?? [:]
    }

    func put(_ path: String, body: [String: Any]? = nil) throws -> (status: Int, json: [String: Any]) {
        let (status, json) = try request(method: "PUT", path: path, jsonBody: body)
        return (status, (json as? [String: Any]) ?? [:])
    }

    func patch(_ path: String, body: [String: Any]) throws -> [String: Any] {
        let (_, json) = try request(method: "PATCH", path: path, jsonBody: body)
        return (json as? [String: Any]) ?? [:]
    }

    func delete(_ path: String) throws -> Int {
        let (status, _) = try request(method: "DELETE", path: path)
        return status
    }

    static func percentEncodePathSegment(_ raw: String) -> String {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/?#")
        return raw.addingPercentEncoding(withAllowedCharacters: allowed) ?? raw
    }
}
