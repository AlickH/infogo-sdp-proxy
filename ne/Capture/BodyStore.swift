import Foundation

/// body 落盘的限额。
///
/// 默认值来自抓包工具的通用经验：单条 4 MiB 足够覆盖绝大多数 JSON/HTML，
/// 更大的通常是视频或安装包——那些截断比全存更有用。会话总量 50 MiB 与
/// `CaptureLimits.bytes` 同量级，避免「策略说 50 MB，body 却写了 2 GB」。
struct BodyLimits: Codable, Equatable {
    /// 单条 body 的最大落盘字节；超出截断并标记。
    var singleBody: Int = 4 * 1024 * 1024
    /// 单个会话内 body 总字节上限；达到后不再落盘新 body。
    var sessionTotal: UInt64 = 50 * 1024 * 1024

    static let disabled = BodyLimits(singleBody: 0, sessionTotal: 0)

    var isEnabled: Bool { singleBody > 0 && sessionTotal > 0 }
}

/// 抓包会话的 body 存储。
///
/// ## 默认关闭
///
/// body 是明文，可能含表单密码、Token、个人数据。**必须由用户显式开启**；
/// 未开启时引擎不缓冲 body，这里也不会被调用。
///
/// ## 截断而不是拒绝
///
/// 超过单条上限时存前 N 字节并标 `truncated`，`originalSize` 记真实长度。
/// 拒绝整条会让「这条请求到底传了什么」无从判断；截断至少能看到开头和大小。
///
/// ## 磁盘布局
///
/// ```text
/// <root>/bodies/<key>.bin    原始字节（可能是 chunked 的线格式，未解码）
/// <root>/bodies/<key>.json   BodyRef 元数据
/// ```
///
/// 用两个文件而不是把 body 塞进会话记录 JSON：body 可能是二进制，塞进 JSON
/// 要 base64 膨胀 33%，且会让记录文件大到无法按条读取。
///
/// ## 不做的事
///
/// - 不解 chunked、不解 gzip：存的是「传输中的字节」。解码属于展示层，
///   且解码后的长度与真实传输量不一致，会让限额失真。
/// - 不做内容级脱敏：无法可靠识别 body 里的密码。开启即视为用户接受明文落盘，
///   界面必须明确提示（见 docs/MITM.md 安全一节）。
final class BodyStore: @unchecked Sendable {
    private let root: URL
    private let limits: BodyLimits
    private let lock = NSLock()
    private var used: UInt64 = 0
    private var dirReady = false

    /// 存储根目录，通常是 `<会话目录>/bodies`。
    init(root: URL, limits: BodyLimits) {
        self.root = root
        self.limits = limits
        // 恢复已用量：会话可能在进程重启后被重新打开，不能从 0 起算。
        self.used = Self.scanUsedBytes(root: root)
    }

    private func ensureDirectory() throws {
        lock.lock()
        defer { lock.unlock() }
        if dirReady { return }
        try FileManager.default.createDirectory(
            at: root, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        dirReady = true
    }

    /// 当前会话已落盘 body 总字节。
    var usedBytes: UInt64 {
        lock.lock(); defer { lock.unlock() }
        return used
    }

    var isEnabled: Bool { limits.isEnabled }

    /// 单条 body 上限。引擎按它决定缓冲多少字节：缓冲必须与落盘上限一致，
    /// 否则会把几十 MB 读进内存只为再截断一次。
    var singleBodyLimit: Int { limits.singleBody }

    /// 落一条 body。返回 nil 表示：未启用、会话额度已满、或写盘失败。
    ///
    /// 调用方（引擎）拿到 nil 时应把「未保存 body」记进事务备注，
    /// 而不是让 UI 显示一条空 body。
    func store(_ data: Data,
               contentType: String? = nil,
               contentEncoding: String? = nil,
               originalSize explicitOriginalSize: Int? = nil) -> BodyRef? {
        guard limits.isEnabled else { return nil }

        // 锁内算 allowance 并预留额度：先查后写会让并发调用都以为还有剩余额度。
        lock.lock()
        let remaining = limits.sessionTotal > used ? limits.sessionTotal - used : 0
        guard remaining > 0 else { lock.unlock(); return nil }
        // 单条上限与会话剩余额度取小：宁可少存，也不超会话总额。
        let allowance = min(UInt64(limits.singleBody), remaining)
        let truncated = UInt64(data.count) > allowance
        let payloadCount = truncated ? Int(allowance) : data.count
        used += UInt64(payloadCount)
        lock.unlock()

        // 调用方可能已经在内存里截断过；此时真实长度由它告知，不能用
        // payload 的长度冒充原始长度。
        let original = max(data.count, explicitOriginalSize ?? data.count)
        let stored = BodyRef(key: UUID().uuidString,
                                size: payloadCount,
                                originalSize: original,
                                truncated: truncated || original > payloadCount,
                                isText: Self.looksTextual(contentType: contentType),
                                contentType: contentType,
                                contentEncoding: contentEncoding)

        let binURL = root.appendingPathComponent("\(stored.key).bin")
        let jsonURL = root.appendingPathComponent("\(stored.key).json")
        do {
            try ensureDirectory()
            if truncated {
                try Data(data.prefix(payloadCount)).write(to: binURL, options: .atomic)
            } else {
                try data.write(to: binURL, options: .atomic)
            }
            try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                   ofItemAtPath: binURL.path)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            try encoder.encode(stored).write(to: jsonURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                   ofItemAtPath: jsonURL.path)
        } catch {
            // .bin 已写而 .json 失败时删 .bin：留下的孤儿文件会占额度且无引用可读。
            try? FileManager.default.removeItem(at: binURL)
            lock.lock()
            used = used >= UInt64(payloadCount) ? used - UInt64(payloadCount) : 0
            lock.unlock()
            return nil
        }
        return stored
    }

    /// 读回 body 字节。
    func load(_ body: BodyRef) throws -> Data {
        try Self.load(key: body.key, root: root)
    }

    /// 按 root + key 读取（读侧不需要限额与已用量扫描）。key 不合规时抛错。
    static func load(key: String, root: URL) throws -> Data {
        guard let fileURL = CapturePathGuard.fileURL(key: key, root: root, suffix: ".bin")
        else { throw CocoaError(.fileNoSuchFile) }
        return try Data(contentsOf: fileURL)
    }

    /// 读回文本形态；二进制或解码失败返回 nil。
    func loadText(_ body: BodyRef) -> String? {
        guard body.isText, let data = try? load(body) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    // MARK: - 内部

    private static func scanUsedBytes(root: URL) -> UInt64 {
        let files = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
        var total: UInt64 = 0
        for name in files where name.hasSuffix(".bin") {
            let path = root.appendingPathComponent(name).path
            let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size]
            if let size = size as? NSNumber {
                total += size.uint64Value
            }
        }
        return total
    }

    private static let textualTokens = [
        "json", "xml", "javascript", "x-www-form-urlencoded", "graphql",
    ]

    /// 文本判定：只用于 UI 选预览方式，判错不影响数据正确性。
    static func looksTextual(contentType: String?) -> Bool {
        guard let contentType, !contentType.isEmpty else { return false }
        let u = contentType.utf8
        if u.count >= 5 {
            var i = u.startIndex
            let t: [UInt8] = [116, 101, 120, 116, 47] // "text/"
            var isText = true
            for expected in t {
                let b = u[i]
                let lower = (b >= 65 && b <= 90) ? (b &+ 32) : b
                if lower != expected { isText = false; break }
                i = u.index(after: i)
            }
            if isText { return true }
        }
        for token in textualTokens {
            let tb = token.utf8
            let n = tb.count
            guard u.count >= n else { continue }
            let first = tb[tb.startIndex]
            let limit = u.index(u.endIndex, offsetBy: -n)
            var start = u.startIndex
            while start <= limit {
                let sb = u[start]
                if ((sb >= 65 && sb <= 90) ? (sb &+ 32) : sb) == first {
                    var ia = u.index(after: start)
                    var ib = tb.index(after: tb.startIndex)
                    var ok = true
                    while ib < tb.endIndex {
                        let cb = u[ia]
                        if ((cb >= 65 && cb <= 90) ? (cb &+ 32) : cb) != tb[ib] { ok = false; break }
                        ia = u.index(after: ia)
                        ib = tb.index(after: ib)
                    }
                    if ok { return true }
                }
                if start == limit { break }
                start = u.index(after: start)
            }
        }
        return false
    }
}
