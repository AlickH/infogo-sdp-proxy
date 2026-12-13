import Foundation

/// 已落盘 body 的引用与元数据。
///
/// 只有大小、类型、是否截断这些「界面要显示」的字段；真正的字节在
/// `BodyStore` 里按 key 读。放在事务模型里而不是嵌套在抓包模块，是因为
/// 「这个事务有没有 body、多大」属于事务自身的属性。
struct BodyRef: Equatable, Codable {
    let key: String
    /// 实际落盘字节。
    let size: Int
    /// 原始长度（未截断时等于 size）。
    let originalSize: Int
    let truncated: Bool
    /// 是否文本（决定预览方式，不参与数据正确性）。
    let isText: Bool
    let contentType: String?
    let contentEncoding: String?
}

/// 已落盘头的引用。
///
/// 和 body 一样，事务只持有引用；真实字段在 `HeaderStore` 里。带
/// `redactedNames` 让 UI 能说明「这些头是脱敏的」，而不是让用户以为
/// Cookie 本来就是 `***`。
struct HeaderRef: Equatable, Codable {
    let key: String
    let requestCount: Int
    let responseCount: Int
    let redactedNames: [String]
    /// 请求/响应 trailers 条数。默认 0 保持旧构造器兼容。
    var requestTrailerCount: Int = 0
    var responseTrailerCount: Int = 0
}

/// 一次 HTTP 事务：一个请求 + 它对应的响应。
///
/// ## 为什么和连接分开
///
/// 连接级记录（`ne/Merged/Net/RequestLog.swift`）回答「这条 TCP 去了哪」；
/// 事务回答「这个页面里每个请求发生了什么」。HTTP/1.1 keep-alive 让一条连接
/// 承载多个事务，h2 让一条连接并发多个 stream——用连接记录去表达请求详情，
/// 字段永远对不上（状态码不存在于连接上，URL 也不存在于连接上）。
///
/// ## 时序字段
///
/// `startedAt` 起算，`firstByteAt` 是**响应头首字节**到达的时刻（不是连接
/// 建立）。TTFB 只在请求级有意义：连接建立可能被上一次事务复用掉了。
///
/// 首期不存 body：body 是否落盘由抓包会话单独决定，不混进内存里的最近列表。
struct HTTPTransaction {
    /// 稳定身份。流量、状态码是异步补的，更新必须靠 id 定位。
    let id: UUID
    /// 所属连接。连接记录被淘汰后事务仍然保留，所以这里只是引用不是外键。
    let connectionID: UUID
    /// h2 的 stream id；h1 为 nil。
    let streamID: UInt32?
    /// 同一连接内的序号（h1 keep-alive 递增；h2 按 HEADERS 到达顺序）。
    let sequence: Int

    var request: Request
    var response: Response?

    let startedAt: Date
    var firstByteAt: Date?
    var endedAt: Date?

    /// 命中的 HTTP 规则原文（或连接级规则兜底）。
    var rule: String?
    /// 规则指向的策略组名（若由连接级策略组解析）。
    var group: String? = nil
    /// 规则解析后的策略名（DIRECT / REJECT / 代理名）。
    var policy: String?
    /// 来源本地地址（用于进程/应用归属匹配与链路展示）。
    var localAddress: String? = nil
    /// 远端真实 IP（供详情页展示响应链路）。
    var remoteAddress: String? = nil
    /// 远端 IP 国家/地区代码（GeoIP）。
    var country: String? = nil

    /// 处理过程中产生的备注：改写命中、body 超限、跳过原因等。
    /// UI 要能回答「为什么这条请求没有 body」，靠的就是这些。
    var notes: [String] = []

    /// 客户端 → 上游 / 上游 → 客户端的 body 字节数。
    /// 不含 TLS 记录头与 h2 帧头——那是连接级开销。
    var bytesUp: UInt64 = 0
    var bytesDown: UInt64 = 0

    var error: String?

    /// 请求/响应 body 的落盘引用。nil 表示没有 body 或没有开启 body 抓取。
    /// 具体字节在 `BodyStore` 里，事务本身不持有内容——否则内存里会囤积
    /// 几十 MB 的 body。
    var requestBody: BodyRef?
    var responseBody: BodyRef?

    /// 请求/响应头快照。nil 表示没有开启头存储。
    var headers: HeaderRef?

    /// 请求 trailers（h2 trailing HEADERS 或 h1 chunked 请求尾）。独立于请求头存放，
    /// 检视器分段展示用；原始值，仅经预览/落盘时脱敏。
    var requestTrailers: [HeaderField] = []

    /// 响应 trailers（如 gRPC 的 `grpc-status`）。来源为上游 chunked 尾块或 h2 trailing HEADERS。
    var responseTrailers: [HeaderField] = []

    /// GraphQL operation 名（批次时为去重后逗号拼接，如 `GetUser,UpdateProfile`）。
    /// 请求正文就绪时提取；非 GraphQL 正文为 nil。
    var graphqlOperation: String? = nil

    /// 发起进程快照（建连时按源端口经 FlameHelper 反查）。反查失败为 nil，
    /// 不阻塞连接；界面据此按应用归因，端口复用后快照仍指向原进程。
    var processName: String? = nil
    var processPath: String? = nil
    var processPid: Int32? = nil

    /// WebSocket 帧与重组消息（101 升级后旁路记录）。仅抓包开启时记录；
    /// 内存预览与落盘会话共用这一份，截断上限见 `WSFrameTap`。
    var wsFrames: [WSFrameRecord] = []
    var wsMessages: [WSMessageRecord] = []

    /// 请求侧快照。头本身不保留（可能含 Cookie/Token），只保留规则需要和
    /// UI 展示必需的字段，其余按需从抓包会话取。
    struct Request {
        let method: String
        let scheme: String
        let host: String
        let port: UInt16
        /// path + query（不含 scheme/host）。
        let path: String
        let userAgent: String?
        /// 声明的 body 长度；chunked 时为 nil。
        let declaredBodyLength: Int?

        /// 规则匹配用的完整 URL。
        var url: String {
            let defaultPort = scheme == "https" ? 443 : 80
            let authority = port == defaultPort ? host : "\(host):\(port)"
            return "\(scheme)://\(authority)\(path)"
        }
    }

    /// 响应侧快照。
    struct Response {
        let status: Int
        let contentType: String?
        let declaredLength: Int?
        let isChunked: Bool
    }

    /// 事务是否已结束。
    var isComplete: Bool { endedAt != nil }

    /// 总耗时（毫秒）。未结束时返回 nil。
    var durationMs: Int? {
        guard let endedAt else { return nil }
        // 四舍五入而不是截断：0.05s 用 Double 表示会差一个 ULP，截断后变成
        // 49ms，界面和 HAR 里会系统性地少报 1ms。
        return Int((endedAt.timeIntervalSince(startedAt) * 1000).rounded())
    }

    /// TTFB（毫秒）。响应头首字节到达的时间。
    var ttfbMs: Int? {
        guard let firstByteAt else { return nil }
        return Int((firstByteAt.timeIntervalSince(startedAt) * 1000).rounded())
    }
}
