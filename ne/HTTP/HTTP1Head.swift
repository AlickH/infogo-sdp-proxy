import Foundation

/// HTTP/1.1 请求头解析（只到 header 为止，不碰 body）。
///
/// ## 为什么只解 header
///
/// 请求级分流、`USER-AGENT` / `URL-REGEX` 规则、最近请求列表、URL 重写，
/// 需要的全部信息都在**请求行 + 头**里。body 是否缓冲由抓包/body 改写单独
/// 决定，不能和头部解析耦合——否则默认路径会把每个 POST 都读进内存。
///
/// ## 为什么返回 needMore 而不是等
///
/// 头可能跨 TCP 段到达。调用方要把已读字节留着继续拼，直到拿到 `\r\n\r\n`
/// 或超过上限。解析器不持有状态，也不消费输入。
///
/// ## 刻意不做的兼容
///
/// - 不接受 HTTP/0.9；
/// - 不接受 `obs-fold`（续行以空格开头）；RFC 7230 已废弃，现代客户端不发；
/// - 不接受没有 `\r\n` 的裸 `\n` 分隔——放行它会让「看起来能用」的实现
///   在遇到真正的畸形流量时行为不可预测。
enum HTTP1HeadParser {
    /// 头部大小上限。超过就返回 malformed，由调用方回 431 或直接关闭。
    ///
    /// 8 KiB 是多数服务端的默认；这里放宽到 32 KiB，因为浏览器带 Cookie
    /// 的请求经常超过 8 KiB。
    static let maxHeadBytes = 32 * 1024

    enum Result: Equatable {
        case needMore
        case malformed(String)
        case request(HTTP1Request)
    }

    /// 解析请求头。
    ///
    /// - Parameter input: 从连接开头（或上一个请求结束处）开始的字节。
    static func parseRequest(_ input: Data) -> Result {
        // 上限只在「还没找到头结束」时才有意义：缓冲区里可能已经同时装了
        // 头和一段 body，按总长度拒绝会把合法的 POST 误判成畸形请求。
        guard let headEnd = findHeadEnd(input) else {
            return input.count > maxHeadBytes
                ? .malformed("请求头超过 \(maxHeadBytes) 字节")
                : .needMore
        }
        // headEnd 指向 \r\n\r\n 之后（零拷贝解码头部字节）
        let headEndIdx = input.index(input.startIndex, offsetBy: headEnd - 4)
        let headSlice = input[input.startIndex..<headEndIdx]
        guard let text = String(bytes: headSlice, encoding: .utf8) else {
            return .malformed("请求头不是合法 UTF-8")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let requestLine = lines.first, !requestLine.isEmpty else {
            return .malformed("缺少请求行")
        }
        guard let (method, target, version) = parseRequestLine(requestLine) else {
            return .malformed("请求行格式错误：\(requestLine)")
        }

        var headers: [HTTP1Field] = []
        headers.reserveCapacity(max(0, lines.count - 1))
        for line in lines.dropFirst() {
            if line.isEmpty { continue }
            guard let (name, value) = parseHeaderLine(line) else {
                return .malformed("请求头格式错误：\(line)")
            }
            headers.append(HTTP1Field(name: name, value: value))
        }
        if let reason = validateHeaders(headers) {
            return .malformed(reason)
        }
        // Host 是 HTTP/1.1 的必需头（RFC 9112 §3.2）。缺失时不少客户端
        // 仍能工作，但我们拿不到目标域名，无法做域名/URL 规则。这里不拒绝，
        // 交给调用方决定（用连接目标兜底）。
        return .request(HTTP1Request(method: method, target: target,
                                     version: version, headers: headers,
                                     headLength: headEnd))
    }

    /// 解析响应头（状态行 + 头）。
    ///
    /// 首期只用来拿状态码、Content-Type 和 Content-Length：转发仍然是原始字节，
    /// 但最近请求列表、body 处理策略（是否缓冲/是否改写）都要靠这几个字段。
    static func parseResponseHead(_ input: Data) -> ResponseResult {
        guard let headEnd = findHeadEnd(input) else {
            return input.count > maxHeadBytes
                ? .malformed("响应头超过 \(maxHeadBytes) 字节")
                : .needMore
        }
        let headEndIdx = input.index(input.startIndex, offsetBy: headEnd - 4)
        let headSlice = input[input.startIndex..<headEndIdx]
        guard let text = String(bytes: headSlice, encoding: .utf8) else {
            return .malformed("响应头不是合法 UTF-8")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let statusLine = lines.first, !statusLine.isEmpty else {
            return .malformed("缺少状态行")
        }
        let parts = statusLine.split(separator: " ", maxSplits: 2,
                                     omittingEmptySubsequences: true)
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."),
              let status = Int(parts[1]), (100...599).contains(status) else {
            return .malformed("状态行格式错误：\(statusLine)")
        }
        var headers: [HTTP1Field] = []
        headers.reserveCapacity(max(0, lines.count - 1))
        for line in lines.dropFirst() where !line.isEmpty {
            guard let (name, value) = parseHeaderLine(line) else {
                return .malformed("响应头格式错误：\(line)")
            }
            headers.append(HTTP1Field(name: name, value: value))
        }
        if let reason = validateHeaders(headers) {
            return .malformed(reason)
        }
        return .response(HTTP1ResponseHead(status: status,
                                           version: String(parts[0]),
                                           headers: headers,
                                           headLength: headEnd))
    }

    enum ResponseResult: Equatable {
        case needMore
        case malformed(String)
        case response(HTTP1ResponseHead)
    }

    /// 状态码对应的原因短语。只用于我们重新编码响应头；未知码给空串，
    /// 不影响客户端解析（客户端只看数字）。
    static func statusText(_ status: Int) -> String {
        switch status {
        case 100: return "Continue"
        case 200: return "OK"
        case 204: return "No Content"
        case 206: return "Partial Content"
        case 301: return "Moved Permanently"
        case 302: return "Found"
        case 304: return "Not Modified"
        case 400: return "Bad Request"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 500: return "Internal Server Error"
        case 502: return "Bad Gateway"
        case 503: return "Service Unavailable"
        case 504: return "Gateway Timeout"
        default: return ""
        }
    }

    /// 解析状态行里的状态码。响应侧的其余部分由完整的 response codec 负责。
    static func parseStatusCode(_ line: String) -> Int? {
        // "HTTP/1.1 200 OK"
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1.") else { return nil }
        guard let code = Int(parts[1]), (100...599).contains(code) else { return nil }
        return code
    }

    // MARK: - 内部

    /// 找到头结束位置：返回 `\r\n\r\n` 之后的偏移（零拷贝指针扫描，支持非零 startIndex）。
    private static func findHeadEnd(_ data: Data) -> Int? {
        data.withUnsafeBytes { raw in
            let count = raw.count
            guard count >= 4 else { return nil }
            let limit = count - 4
            var i = 0
            while i <= limit {
                if raw[i] == 0x0D,
                   raw[i + 1] == 0x0A,
                   raw[i + 2] == 0x0D,
                   raw[i + 3] == 0x0A {
                    return i + 4
                }
                i += 1
            }
            return nil
        }
    }

    private static func parseRequestLine(_ line: String) -> (String, String, String)? {
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count == 3 else { return nil }
        let method = String(parts[0])
        let target = String(parts[1])
        let version = String(parts[2])
        guard isToken(method), !target.isEmpty, version.hasPrefix("HTTP/1.") else {
            return nil
        }
        return (method, target, version)
    }

    private static func parseHeaderLine(_ line: String) -> (String, String)? {
        // 以空格开头是 obs-fold，明确拒绝。
        guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else {
            return nil
        }
        let name = String(line[..<colon])
        guard isToken(name) else { return nil }
        var value = String(line[line.index(after: colon)...])
        // 字段值两侧的 OWS 要去掉（RFC 9112 §5）。
        value = value.trimmingCharacters(in: .whitespaces)
        return (name, value)
    }

    /// 请求头与响应头共用的分帧安全校验：重复 Host、重复 Content-Length、
    /// Content-Length 与 Transfer-Encoding 并存、头值控制字符都会让 body
    /// 边界产生歧义，必须在解析层直接判畸形，不能靠转发层猜。
    static func validateHeaders(_ headers: [HTTP1Field]) -> String? {
        var hostCount = 0
        var contentLengthCount = 0
        var hasTransferEncoding = false
        for field in headers {
            for byte in field.value.utf8 where byte < 0x20 && byte != 0x09 {
                return "头值含控制字符：\(field.name)"
            }
            if asciiCaseInsensitiveEquals(field.name, "host") {
                hostCount += 1
            } else if asciiCaseInsensitiveEquals(field.name, "content-length") {
                for token in field.value.split(separator: ",", omittingEmptySubsequences: false) {
                    let trimmed = token.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.isEmpty,
                          trimmed.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else {
                        return "Content-Length 非法：\(field.value)"
                    }
                    contentLengthCount += 1
                }
            } else if asciiCaseInsensitiveEquals(field.name, "transfer-encoding") {
                hasTransferEncoding = true
            }
        }
        if hostCount > 1 { return "重复 Host 头" }
        if contentLengthCount > 1 { return "重复 Content-Length 头" }
        if hasTransferEncoding, contentLengthCount > 0 {
            return "Content-Length 与 Transfer-Encoding 并存"
        }
        return nil
    }

    /// 逐跳头集合：固定集合加上各条 Connection 头列出的 token。
    /// 升级路径不含 upgrade（该头在升级协商中是端到端语义）；调用方在升级
    /// 转发时还须保留 connection 本身（Connection: Upgrade）。
    static func hopByHopHeaderNames(connection: String?, isUpgrade: Bool = false) -> Set<String> {
        var names: Set<String> = [
            "connection", "keep-alive", "proxy-connection", "te", "trailer",
            "transfer-encoding", "proxy-authorization",
        ]
        if !isUpgrade { names.insert("upgrade") }
        if let connection {
            for rawToken in connection.split(separator: ",", omittingEmptySubsequences: true) {
                let token = rawToken.trimmingCharacters(in: .whitespaces).lowercased()
                if isToken(token) { names.insert(token) }
            }
        }
        return names
    }

    static func hopByHopHeaderNames(connectionValues: [String],
                                    isUpgrade: Bool = false) -> Set<String> {
        hopByHopHeaderNames(connection: connectionValues.joined(separator: ", "),
                            isUpgrade: isUpgrade)
    }

    /// RFC 7230 token 字符查找表（128B 静态表，替代每次调用构建 77 元素 Set<Character>）。
    private static let tokenTable: [Bool] = {
        var t = [Bool](repeating: false, count: 128)
        for b in "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".utf8 {
            t[Int(b)] = true
        }
        return t
    }()

    /// RFC 7230 token 字符集（零堆分配 O(n) UTF-8 查表）。
    static func isToken(_ s: String) -> Bool {
        let utf8 = s.utf8
        guard !utf8.isEmpty else { return false }
        for b in utf8 {
            if b >= 128 || !tokenTable[Int(b)] { return false }
        }
        return true
    }

    /// 零分配 ASCII 大小写不敏感相等比较（用于 HTTP 头名查找）。
    @inline(__always)
    static func asciiCaseInsensitiveEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = lhs.utf8
        let b = rhs.utf8
        guard a.count == b.count else { return false }
        var ia = a.startIndex
        var ib = b.startIndex
        while ia < a.endIndex {
            var ca = a[ia]
            var cb = b[ib]
            if ca >= 0x41 && ca <= 0x5A { ca |= 0x20 }
            if cb >= 0x41 && cb <= 0x5A { cb |= 0x20 }
            if ca != cb { return false }
            ia = a.index(after: ia)
            ib = b.index(after: ib)
        }
        return true
    }
}

/// 一个头字段。保序保存，因为部分头（如 `Cookie`、`Set-Cookie`）的顺序
/// 和重复都有语义，合并会改变行为。
struct HTTP1Field: Equatable {
    let name: String
    let value: String
}

/// 解析后的请求头。body 不在这里。
struct HTTP1Request: Equatable {
    let method: String
    /// origin-form（`/path?q`）或 absolute-form（`http://host/path`）。
    let target: String
    let version: String
    let headers: [HTTP1Field]
    /// 头部总长度（含结尾 `\r\n\r\n`），调用方据此切出 body 起点。
    let headLength: Int

    /// 头查找：字段名不区分大小写（零 String 分配）。
    func value(_ name: String) -> String? {
        headers.first { HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, name) }?.value
    }

    /// 所有同名头（如多个 Cookie，虽然实际很少）。
    func values(_ name: String) -> [String] {
        headers.filter { HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, name) }.map(\.value)
    }

    var host: String? {
        guard let raw = value("Host")?.trimmingCharacters(in: .whitespaces), !raw.isEmpty
        else { return nil }
        // Host 可以带端口，且可能是 v6 字面量。
        let (host, _) = MITMHostList.splitPort(raw)
        return MITMHostList.normalize(host)
    }

    var userAgent: String? {
        value("User-Agent")
    }

    /// 还原成规则能用的完整 URL。
    ///
    /// - absolute-form（代理请求）直接返回自身；
    /// - origin-form 用 `scheme://host[:port]path` 拼。
    ///
    /// 端口只在「显式写出来且不是默认端口」时保留，避免同一个 URL 出现
    /// `https://a.com:443/x` 和 `https://a.com/x` 两种写法导致规则漏匹配。
    func fullURL(scheme: String) -> String? {
        if target.hasPrefix("http://") || target.hasPrefix("https://") {
            return target
        }
        guard let hostHeader = value("Host")?.trimmingCharacters(in: .whitespaces),
              !hostHeader.isEmpty,
              let host else { return nil }
        let path = target.hasPrefix("/") ? target : "/" + target
        // 规则里的正则按用户看到的 URL 写，v6 字面量必须带方括号。
        let displayHost = host.contains(":") ? "[\(host)]" : host
        let defaultPort: UInt16 = scheme == "https" ? 443 : 80
        let (_, port) = MITMHostList.splitPort(hostHeader)
        if let port, port != defaultPort {
            return "\(scheme)://\(displayHost):\(port)\(path)"
        }
        return "\(scheme)://\(displayHost)\(path)"
    }

    /// 替换请求行里的 target（URL 改写后要改这里）。
    func replacingTarget(_ newTarget: String) -> HTTP1Request {
        HTTP1Request(method: method, target: newTarget, version: version,
                     headers: headers, headLength: headLength)
    }

    /// 设置头：同名（忽略大小写）替换，不存在则追加。
    ///
    /// 只允许 set/add，不提供删除：删掉 `Content-Length` / `Transfer-Encoding`
    /// 会让上游无法判断 body 边界，属于必须显式设计的能力。
    func settingHeader(_ name: String, _ value: String) -> HTTP1Request {
        var updated = headers.filter { !HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, name) }
        updated.append(HTTP1Field(name: name, value: value))
        return HTTP1Request(method: method, target: target, version: version,
                            headers: updated, headLength: headLength)
    }

    /// 删除指定请求头（不区分大小写，重复同名头一并删除）。
    func removingHeader(_ name: String) -> HTTP1Request {
        HTTP1Request(method: method, target: target, version: version,
                     headers: headers.filter {
                         !HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, name)
                     },
                     headLength: headLength)
    }

    /// 序列化回头部字节（不含 body）。改写后要按原样发出去。
    func serialized() -> Data {
        var out = ""
        out.reserveCapacity(64 + headers.count * 40)
        out += "\(method) \(target) \(version)\r\n"
        for field in headers {
            out += "\(field.name): \(field.value)\r\n"
        }
        out += "\r\n"
        return Data(out.utf8)
    }
}

/// 解析后的响应头。body 不在这里。
struct HTTP1ResponseHead: Equatable {
    let status: Int
    let version: String
    let headers: [HTTP1Field]
    /// 头部总长度（含结尾 `\r\n\r\n`）。
    let headLength: Int

    func value(_ name: String) -> String? {
        headers.first { HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, name) }?.value
    }

    var contentType: String? { value("Content-Type") }
    /// 响应是否声明了 body 长度。chunked 时这里返回 nil。
    var declaredLength: Int? { value("Content-Length").flatMap(Int.init) }
    var isChunked: Bool {
        value("Transfer-Encoding")?.lowercased().contains("chunked") == true
    }

    /// 设置头：同名替换，不存在则追加。与请求侧同样的限制：不删除。
    func settingHeader(_ name: String, _ value: String) -> HTTP1ResponseHead {
        var updated = headers.filter { !HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, name) }
        updated.append(HTTP1Field(name: name, value: value))
        return HTTP1ResponseHead(status: status, version: version,
                                 headers: updated, headLength: headLength)
    }

    /// 删除指定响应头（不区分大小写，重复同名头一并删除）。
    func removingHeader(_ name: String) -> HTTP1ResponseHead {
        HTTP1ResponseHead(status: status, version: version,
                          headers: headers.filter {
                              !HTTP1HeadParser.asciiCaseInsensitiveEquals($0.name, name)
                          },
                          headLength: headLength)
    }

    /// 序列化响应头（状态行 + 头 + 空行）。响应头改写后必须重新编码，
    /// 不能再转发原始字节。
    func serialized() -> Data {
        var out = ""
        out.reserveCapacity(64 + headers.count * 40)
        out += "\(version) \(status) \(HTTP1HeadParser.statusText(status))\r\n"
        for field in headers {
            out += "\(field.name): \(field.value)\r\n"
        }
        out += "\r\n"
        return Data(out.utf8)
    }
}
