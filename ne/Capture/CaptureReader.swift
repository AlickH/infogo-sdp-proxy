import Foundation

/// 抓包会话的**读**侧：把落盘的记录重新组装成可展示的详情。
///
/// ## 为什么单独一个类型
///
/// 写侧（`CaptureRecorder`）持有进行中的会话状态；读侧只读取已结束（或正在
/// 写）的目录，进程重启后仍要能工作。把两者混在一起会让「读历史会话」被迫
/// 依赖「有活动会话」这个前提。
///
/// ## 目录约定
///
/// ```text
/// <root>/<session>/
///   meta.json
///   NNNNNNNN.json          记录（含 headersKey / requestBody.key 等引用）
///   headers/<key>.json     头快照
///   bodies/<key>.bin       body 字节
/// ```
///
/// 读侧不校验限额、不重新脱敏：脱敏发生在写入时，已经体现在文件内容里。
struct CaptureRecord: Codable, Equatable {
    let sequence: Int
    let method: String
    let scheme: String
    let host: String
    let port: Int
    let path: String
    let startedAt: Date
    let bytesUp: Int
    let bytesDown: Int
    let userAgent: String?
    let status: Int?
    let contentType: String?
    let contentLength: Int?
    let chunked: Bool?
    let durationMs: Int?
    let ttfbMs: Int?
    let rule: String?
    let policy: String?
    let error: String?
    let notes: [String]?
    /// 头快照的引用（文件名）。
    let headersKey: String?
    let headers: HeaderMeta?
    let requestBody: BodyMeta?
    let responseBody: BodyMeta?
    /// GraphQL operation 名。旧会话文件无此键，解码为 nil。
    var graphqlOperation: String? = nil
    /// 发起进程快照。旧会话文件无此键，解码为 nil。
    var processName: String? = nil
    var processPath: String? = nil
    var processPid: Int32? = nil
    /// WebSocket 帧与消息旁路记录。旧会话文件无此键，解码为 nil。
    var wsFrames: [WSFrameMeta]? = nil
    var wsMessages: [WSMessageMeta]? = nil

    struct WSFrameMeta: Codable, Equatable {
        let direction: String
        let offsetMs: Int
        let opcode: Int
        let fin: Bool
        let rsv1: Bool
        let payloadBase64: String
        let payloadSize: Int
        let truncated: Bool
    }

    struct WSMessageMeta: Codable, Equatable {
        let direction: String
        let offsetMs: Int
        let opcode: Int
        let payloadBase64: String
        let payloadSize: Int
        let compressed: Bool
        let truncated: Bool
    }

    struct HeaderMeta: Codable, Equatable {
        let requestCount: Int
        let responseCount: Int
        let redactedNames: [String]
        /// trailers 条数。旧会话文件无此键，解码为 nil（视为 0）。
        var requestTrailerCount: Int? = nil
        var responseTrailerCount: Int? = nil
    }

    struct BodyMeta: Codable, Equatable {
        let key: String
        let size: Int
        let originalSize: Int
        let truncated: Bool
        let isText: Bool
        let contentType: String?
        let contentEncoding: String?
    }

    /// 规则匹配用的完整 URL。
    var url: String {
        let defaultPort = scheme == "https" ? 443 : 80
        let authority = port == defaultPort ? host : "\(host):\(port)"
        return "\(scheme)://\(authority)\(path)"
    }
}

/// 一条记录的完整详情（头 + 可选 body 字节）。
/// 会话的**读侧投影**：只解界面需要的字段。
///
/// 写侧 `CaptureSessionMeta` 还带限额等运行态信息；界面不需要，也不必让主 App
/// 依赖写侧的整套类型。多出来的 JSON 字段会被 Codable 忽略。
struct CaptureSessionSummary: Codable, Equatable, Identifiable {
    let name: String
    let startedAt: Date
    var endedAt: Date?
    var endReason: String?
    var requestCount: Int
    var bytes: UInt64
    var filteredCount: Int

    var id: String { name }
}

struct CaptureDetail {
    let record: CaptureRecord
    var headers: StoredHeaders?
    var requestBody: Data?
    var responseBody: Data?

    var requestBodyText: String? {
        guard record.requestBody?.isText == true, let data = requestBody else { return nil }
        return String(data: data, encoding: .utf8)
    }

    var responseBodyText: String? {
        guard record.responseBody?.isText == true, let data = responseBody else { return nil }
        return String(data: data, encoding: .utf8)
    }
}

enum CaptureReader {
    /// 会话目录 = `<root>/<name>`。
    static func sessionDirectory(root: URL, name: String) -> URL {
        root.appendingPathComponent(name)
    }

    /// 读出一个会话的全部记录，按 sequence 升序。
    ///
    /// 正在写入的会话也能读：只取已经落盘完整的条目，坏文件跳过而不是
    /// 让整个列表失败（用户至少要能看到能看的部分）。
    /// 列出根目录下的所有会话，最新的在前。
    static func sessions(root: URL) -> [CaptureSessionSummary] {
        let entries = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var sessions: [CaptureSessionSummary] = []
        for name in entries {
            // 会话名只接受时间戳形状，根目录里的其它条目跳过。
            guard CapturePathGuard.isValidSessionName(name) else { continue }
            let metaURL = root.appendingPathComponent(name).appendingPathComponent("meta.json")
            guard let data = try? Data(contentsOf: metaURL),
                  var summary = try? decoder.decode(CaptureSessionSummary.self, from: data)
            else { continue }
            summary.endReason = CapturedEndReason.decode(summary.endReason)
            sessions.append(summary)
        }
        return sessions.sorted { $0.startedAt > $1.startedAt }
    }

    /// 把 meta.json 里 encoded 的结束原因映射成中文说明。
    ///
    /// 写侧是枚举原始值（`stopped` / `limit-requests` …）；映射放在读侧，
    /// 避免界面各自硬编码一遍。
    enum CapturedEndReason {
        static func decode(_ raw: String?) -> String? {
            guard let raw else { return nil }
            switch raw {
            case "stopped": return "手动结束"
            case "request-count-limit", "limit-requests": return "达到条数上限"
            case "size-limit", "limit-bytes": return "达到体积上限"
            case "time-limit", "limit-seconds": return "达到时长上限"
            case "error": return "写入出错"
            case "crashed": return "进程退出"
            default: return raw
            }
        }
    }

    static func records(in sessionDirectory: URL) -> [CaptureRecord] {
        let files = (try? FileManager.default.contentsOfDirectory(atPath: sessionDirectory.path))
            ?? []
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var records: [CaptureRecord] = []
        for name in files where name.hasSuffix(".json") && name != "meta.json" {
            let path = sessionDirectory.appendingPathComponent(name)
            guard let data = try? Data(contentsOf: path),
                  let record = try? decoder.decode(CaptureRecord.self, from: data) else {
                continue
            }
            records.append(record)
        }
        return records.sorted { $0.sequence < $1.sequence }
    }

    /// 组装一条记录的详情：按引用去读头与 body。
    ///
    /// body 默认不读（可能很大）：需要时才传 `includeBodies: true`。
    static func detail(of record: CaptureRecord,
                       in sessionDirectory: URL,
                       includeBodies: Bool = true) -> CaptureDetail {
        var detail = CaptureDetail(record: record)
        if let key = record.headersKey, CapturePathGuard.isValidKey(key) {
            detail.headers = HeaderStore.load(
                key: key,
                root: sessionDirectory.appendingPathComponent("headers"))
        }
        guard includeBodies else { return detail }
        let bodiesRoot = sessionDirectory.appendingPathComponent("bodies")
        if let meta = record.requestBody, CapturePathGuard.isValidKey(meta.key) {
            detail.requestBody = try? BodyStore.load(key: meta.key, root: bodiesRoot)
        }
        if let meta = record.responseBody, CapturePathGuard.isValidKey(meta.key) {
            detail.responseBody = try? BodyStore.load(key: meta.key, root: bodiesRoot)
        }
        return detail
    }

    /// 整个会话的详情（含 body）。会话很大时调用方应该分页。
    static func details(in sessionDirectory: URL,
                        includeBodies: Bool = true) -> [CaptureDetail] {
        records(in: sessionDirectory).map {
            detail(of: $0, in: sessionDirectory, includeBodies: includeBodies)
        }
    }
}
