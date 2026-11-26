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

    func requestValue(_ name: String) -> String? {
        let lower = name.lowercased()
        return request.first { $0.name.lowercased() == lower }?.value
    }

    func responseValue(_ name: String) -> String? {
        let lower = name.lowercased()
        return response.first { $0.name.lowercased() == lower }?.value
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
        if dirReady { dirLock.unlock(); return }
        dirLock.unlock()
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        dirLock.lock()
        dirReady = true
        dirLock.unlock()
    }

    var isEnabled: Bool { policy.isEnabled }

    /// 落一次事务的头。返回 nil 表示：未启用、任一侧超限、或写盘失败。
    ///
    /// - Parameters:
    ///   - request: 请求头。
    ///   - response: 响应头；还没有响应时传空数组。
    func store(request: [(name: String, value: String)],
               response: [(name: String, value: String)]) -> HeaderRef? {
        guard policy.isEnabled else { return nil }

        var redacted: [String] = []
        let requestFields = prepare(request, redacted: &redacted)
        let responseFields = prepare(response, redacted: &redacted)
        guard requestFields != nil, responseFields != nil else { return nil }

        let snapshot = StoredHeaders(request: requestFields ?? [],
                                     response: responseFields ?? [],
                                     redactedNames: Array(Set(redacted)).sorted())
        let key = UUID().uuidString
        do {
            try ensureDirectory()
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(snapshot)
                .write(to: root.appendingPathComponent("\(key).json"), options: .atomic)
        } catch {
            return nil
        }
        return HeaderRef(key: key,
                         requestCount: snapshot.request.count,
                         responseCount: snapshot.response.count,
                         redactedNames: snapshot.redactedNames)
    }

    func load(_ ref: HeaderRef) -> StoredHeaders? {
        guard let data = try? Data(contentsOf: root.appendingPathComponent("\(ref.key).json"))
        else { return nil }
        return try? JSONDecoder().decode(StoredHeaders.self, from: data)
    }

    /// 按 root + key 读取（读侧不需要策略）。
    static func load(key: String, root: URL) -> StoredHeaders? {
        guard let data = try? Data(contentsOf: root.appendingPathComponent("\(key).json"))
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
            if policy.maskSensitive {
                let lowerName = field.name.lowercased()
                if policy.sensitiveNames.contains(lowerName) {
                    out.append(HeaderField(name: field.name, value: "***"))
                    redacted.append(lowerName)
                    continue
                }
            }
            out.append(HeaderField(name: field.name, value: field.value))
        }
        return out
    }
}
