import Foundation

/// 头字段的存储策略。
///
/// ## 为什么默认关闭且默认脱敏
///
/// 头里几乎必然含有凭证：`Authorization`、`Cookie`、`Set-Cookie`、
/// `Proxy-Authorization`。请求详情页如果原样展示，等于把用户的会话令牌
/// 摆在屏幕上、录进导出文件、发给截图。所以：
///
/// - 默认**不保存**原始头（`enabled = false`）；
/// - 开启后默认对敏感头脱敏，只保留字段名与「这里有值」；
/// - 脱敏是**替换**而不是截断：截断会泄露长度和前缀，而这些足以用来判断
///   是不是同一个 token。
struct HeaderPolicy: Equatable {
    /// 是否保存头。默认关。
    var enabled = false
    /// 是否对敏感头做脱敏。关掉它意味着导出文件里会有明文凭证，UI 必须二次确认。
    var maskSensitive = true
    /// 敏感字段名（小写比较）。可扩展，比如自定义网关的 `X-Auth-Token`。
    var sensitiveNames: Set<String> = HeaderPolicy.defaultSensitiveNames
    /// 单侧头总字节上限。超了就不存这一侧，而不是截断——截断后的头无法
    /// 重新组装请求，留着只会误导。
    var maxBytes = 32 * 1024

    var isEnabled: Bool { enabled }

    /// 常见的凭证类头。故意不含 `WWW-Authenticate`（是挑战不是凭证），
    /// 也不含 `Proxy-Authenticate`。
    static let defaultSensitiveNames: Set<String> = [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "api-key",
    ]

    /// 敏感判定：精确集合命中，或小写名包含任一凭证类子串。
    /// 子串规则覆盖自定义头（如 `X-Auth-Token`、`X-Session-Id`），
    /// 不必靠枚举清单穷举。
    func isSensitive(name: String) -> Bool {
        let lower = name.lowercased()
        if sensitiveNames.contains(lower) { return true }
        for needle in Self.sensitiveSubstrings where lower.contains(needle) {
            return true
        }
        return false
    }

    func isSensitive(_ name: String) -> Bool {
        isSensitive(name: name)
    }

    static let sensitiveSubstrings = [
        "authorization", "cookie", "token", "api-key", "apikey",
        "secret", "password", "session",
    ]
}

/// 抓包落盘的通用脱敏工具：URL 查询里的凭证参数在写盘/导出前统一掩码。
enum SensitiveData {
    private static let sensitiveParamSubstrings = [
        "token", "password", "passwd", "secret", "sign", "signature",
        "auth", "credential", "session", "api_key", "apikey",
    ]

    /// 把 URL/path 查询中敏感参数的值换成 `***`。
    /// 参数顺序、无查询的路径、URL 片段（`#` 后）均原样保留。
    static func maskedURLPath(_ pathOrURL: String) -> String {
        var fragment = ""
        var head = pathOrURL
        if let hash = pathOrURL.firstIndex(of: "#") {
            fragment = String(pathOrURL[hash...])
            head = String(pathOrURL[..<hash])
        }
        guard let mark = head.firstIndex(of: "?") else { return pathOrURL }
        let prefix = String(head[..<mark])
        let query = String(head[head.index(after: mark)...])
        guard !query.isEmpty else { return pathOrURL }
        let pairs = query.split(separator: "&", omittingEmptySubsequences: false)
            .map { pair -> String in
                guard let eq = pair.firstIndex(of: "=") else { return String(pair) }
                let name = String(pair[..<eq])
                if Self.isSensitiveParam(name) {
                    return "\(name)=***"
                }
                return String(pair)
            }
        return "\(prefix)?\(pairs.joined(separator: "&"))\(fragment)"
    }

    private static func isSensitiveParam(_ name: String) -> Bool {
        let lower = name.lowercased()
        if Self.sensitiveParamSubstrings.contains(where: { lower.contains($0) }) {
            return true
        }
        // 参数名被百分号编码时（如 `%74oken`）也要能识别，输出仍用原名。
        if let decoded = name.removingPercentEncoding?.lowercased(),
           decoded != lower {
            return Self.sensitiveParamSubstrings.contains { decoded.contains($0) }
        }
        return false
    }
}

/// 落盘 key / 会话名的路径穿越校验：只接受本工具自己生成的名字。
enum CapturePathGuard {
    /// UUID 格式的 key（与 `^[0-9A-Fa-f]{8}-…$` 等价的逐字符校验）。
    static func isValidKey(_ key: String) -> Bool {
        let bytes = Array(key.utf8)
        guard bytes.count == 36 else { return false }
        for (index, byte) in bytes.enumerated() {
            if index == 8 || index == 13 || index == 18 || index == 23 {
                guard byte == 45 else { return false } // '-'
            } else {
                let isHex = (byte >= 48 && byte <= 57)
                    || (byte >= 65 && byte <= 70)
                    || (byte >= 97 && byte <= 102)
                guard isHex else { return false }
            }
        }
        return true
    }

    /// 会话名 `yyyy-MM-dd-HHmmss` 或带 `-N` 后缀（与
    /// `^\d{4}-\d{2}-\d{2}-\d{6}(-\d+)?$` 等价）。
    static func isValidSessionName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        func isDigit(_ byte: UInt8) -> Bool { byte >= 48 && byte <= 57 }
        func digits(_ range: Range<Int>) -> Bool {
            range.allSatisfy { isDigit(bytes[$0]) }
        }
        if bytes.count == 17 {
            return bytes[4] == 45 && bytes[7] == 45 && bytes[10] == 45
                && digits(0..<4) && digits(5..<7) && digits(8..<10) && digits(11..<17)
        }
        guard bytes.count > 18, bytes[4] == 45, bytes[7] == 45, bytes[10] == 45,
              bytes[17] == 45,
              digits(0..<4), digits(5..<7), digits(8..<10), digits(11..<17),
              bytes[18...].allSatisfy(isDigit)
        else { return false }
        return true
    }

    /// `<root>/<key><suffix>` 的 URL；key 不合规或标准化路径逃出 root 时返回 nil。
    static func fileURL(key: String, root: URL, suffix: String) -> URL? {
        guard isValidKey(key) else { return nil }
        let candidate = root.appendingPathComponent("\(key)\(suffix)")
        let rootPath = root.standardizedFileURL.path
        let candidatePath = candidate.standardizedFileURL.path
        let prefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
        guard candidatePath.hasPrefix(prefix) else { return nil }
        return candidate
    }
}

/// 一个头字段。名字保留原始大小写（展示用），比较时忽略大小写。
struct HeaderField: Codable, Equatable {
    let name: String
    let value: String
}

/// 一次事务的头快照。
struct StoredHeaders: Codable, Equatable {
    var request: [HeaderField]
    var response: [HeaderField]
    /// 被脱敏的字段名（小写）。UI 用它提示「这些头没有展示真实值」。
    var redactedNames: [String]
    /// 请求/响应 trailers。旧会话文件无此键，解码时按空数组兼容。
    var requestTrailers: [HeaderField] = []
    var responseTrailers: [HeaderField] = []

    func requestValue(_ name: String) -> String? {
        let lower = name.lowercased()
        return request.first { $0.name.lowercased() == lower }?.value
    }

    func responseValue(_ name: String) -> String? {
        let lower = name.lowercased()
        return response.first { $0.name.lowercased() == lower }?.value
    }

    private enum CodingKeys: String, CodingKey {
        case request, response, redactedNames, requestTrailers, responseTrailers
    }

    init(request: [HeaderField], response: [HeaderField], redactedNames: [String],
         requestTrailers: [HeaderField] = [], responseTrailers: [HeaderField] = []) {
        self.request = request
        self.response = response
        self.redactedNames = redactedNames
        self.requestTrailers = requestTrailers
        self.responseTrailers = responseTrailers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        request = try container.decode([HeaderField].self, forKey: .request)
        response = try container.decode([HeaderField].self, forKey: .response)
        redactedNames = try container.decode([String].self, forKey: .redactedNames)
        requestTrailers = try container.decodeIfPresent([HeaderField].self, forKey: .requestTrailers) ?? []
        responseTrailers = try container.decodeIfPresent([HeaderField].self, forKey: .responseTrailers) ?? []
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(request, forKey: .request)
        try container.encode(response, forKey: .response)
        try container.encode(redactedNames, forKey: .redactedNames)
        try container.encode(requestTrailers, forKey: .requestTrailers)
        try container.encode(responseTrailers, forKey: .responseTrailers)
    }
}

/// 头的磁盘存储。
///
/// 与 `BodyStore` 同样的布局：一个 `<key>.json` 一个事务的头快照。
/// 不塞进会话记录 JSON，是因为头可能上千字节，而记录文件要能按条快速读取。
///
/// ## 写入时机
///
/// 一个事务的头要在**响应头到达之后**才完整（请求头早就有）。所以引擎在
/// 事务结束时才调用 `store`，把两侧一起落盘。
final class HeaderStore: @unchecked Sendable {
    private let root: URL
    private let policy: HeaderPolicy
    private let dirLock = NSLock()
    private var dirReady = false

    init(root: URL, policy: HeaderPolicy) {
        self.root = root
        self.policy = policy
    }

    private func ensureDirectory() throws {
        dirLock.lock()
        defer { dirLock.unlock() }
        if dirReady { return }
        try FileManager.default.createDirectory(
            at: root, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        dirReady = true
    }

    var isEnabled: Bool { policy.isEnabled }

    /// 落一次事务的头。返回 nil 表示：未启用、任一侧超限、或写盘失败。
    ///
    /// - Parameters:
    ///   - request: 请求头。
    ///   - response: 响应头；还没有响应时传空数组。
    ///   - requestTrailers / responseTrailers: 两侧 trailers；超限时仅丢弃 trailers，不影响头快照。
    func store(request: [(name: String, value: String)],
               response: [(name: String, value: String)],
               requestTrailers: [(name: String, value: String)] = [],
               responseTrailers: [(name: String, value: String)] = []) -> HeaderRef? {
        guard policy.isEnabled else { return nil }

        var redacted: [String] = []
        let requestFields = prepare(request, redacted: &redacted)
        let responseFields = prepare(response, redacted: &redacted)
        guard requestFields != nil, responseFields != nil else { return nil }
        let requestTrailerFields = prepare(requestTrailers, redacted: &redacted) ?? []
        let responseTrailerFields = prepare(responseTrailers, redacted: &redacted) ?? []

        let snapshot = StoredHeaders(request: requestFields ?? [],
                                     response: responseFields ?? [],
                                     redactedNames: Array(Set(redacted)).sorted(),
                                     requestTrailers: requestTrailerFields,
                                     responseTrailers: responseTrailerFields)
        let key = UUID().uuidString
        do {
            try ensureDirectory()
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let fileURL = root.appendingPathComponent("\(key).json")
            try encoder.encode(snapshot).write(to: fileURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                   ofItemAtPath: fileURL.path)
        } catch {
            return nil
        }
        return HeaderRef(key: key,
                         requestCount: snapshot.request.count,
                         responseCount: snapshot.response.count,
                         redactedNames: snapshot.redactedNames,
                         requestTrailerCount: snapshot.requestTrailers.count,
                         responseTrailerCount: snapshot.responseTrailers.count)
    }

    func load(_ ref: HeaderRef) -> StoredHeaders? {
        Self.load(key: ref.key, root: root)
    }

    /// 按 root + key 读取（读侧不需要策略）。key 不合规时返回 nil。
    static func load(key: String, root: URL) -> StoredHeaders? {
        guard let fileURL = CapturePathGuard.fileURL(key: key, root: root, suffix: ".json"),
              let data = try? Data(contentsOf: fileURL)
        else { return nil }
        return try? JSONDecoder().decode(StoredHeaders.self, from: data)
    }

    // MARK: - 内部

    /// 生成要落盘的头列表。任一侧超限返回 nil（整侧不存）。
    private func prepare(_ fields: [(name: String, value: String)],
                         redacted: inout [String]) -> [HeaderField]? {
        var total = 0
        var out: [HeaderField] = []
        out.reserveCapacity(fields.count)
        for field in fields {
            total += field.name.utf8.count + field.value.utf8.count + 4
            if total > policy.maxBytes { return nil }
            if policy.maskSensitive, policy.isSensitive(name: field.name) {
                out.append(HeaderField(name: field.name, value: "***"))
                redacted.append(field.name.lowercased())
                continue
            }
            out.append(HeaderField(name: field.name, value: field.value))
        }
        return out
    }
}
