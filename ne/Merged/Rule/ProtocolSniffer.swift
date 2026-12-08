import Foundation

/// 连接层协议识别：判断一个连接跑的是什么协议。
///
/// ## 为什么要缓存
///
/// 识别只能看**连接首包的 payload**——TLS ClientHello、HTTP 请求行、QUIC
/// Initial 这些特征只出现在开头。后续包的接续数据没有这些标志，无法再判断。
///
/// 而规则判定发生在**每一个**包上，且必须与首包的判定结果一致：一条连接
/// 不能前面算 HTTPS、后面算 TCP。所以识别结果按五元组缓存，后续包直接复用。
///
/// ## 做不到什么
///
/// - **HTTP/2 明文**：二进制帧，没有可辨认的请求行
/// - **DOH / DOQ / DOT**：与普通 HTTPS/QUIC 在流量层没有区别，只能靠 SNI
///   猜，误判会让规则时灵时不灵，宁可不支持
/// - **加密的 MTProto**：只有明文 abridged 形态有固定首字节
/// - 首包被 TCP 分段且 payload 过短时，本次判不出来（记为 unknown，
///   该连接不再重试——重试也没有新信息）
final class ProtocolSniffer: @unchecked Sendable {
    static let shared = ProtocolSniffer()

    /// 缓存上限。与 RuleHitStore 的连接表同量级。
    private static let maxEntries = 20_000
    /// 条目存活时间（300 秒，单调时钟纳秒）。
    private static let entryTTLNs: UInt64 = 300_000_000_000
    private static let sweepIntervalNs: UInt64 = 30_000_000_000

    private struct Entry {
        let name: String?
        let host: String?
        let atNs: UInt64
    }

    private var entries: [RuleHitStore.ConnKey: Entry] = [:]
    private let lock = NSLock()
    private var lastSweepNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    private var forceHTTPHosts: [String] = []
    private var rawTCPHosts: [String] = []
    private var rawTCPKeywords: [String] = []

    private init() {}

    func configureHostLists(forceHTTP: [String], rawTCP: [String], rawTCPKeywords: [String] = []) {
        lock.lock()
        forceHTTPHosts = forceHTTP.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
        rawTCPHosts = rawTCP.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
        self.rawTCPKeywords = rawTCPKeywords.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
        lock.unlock()
    }

    func shouldKeepRawTCP(host: String, port: UInt16) -> Bool {
        lock.lock()
        let patterns = rawTCPHosts
        let keywords = rawTCPKeywords
        lock.unlock()
        if !keywords.isEmpty, !host.isEmpty {
            let lower = host.lowercased()
            if keywords.contains(where: { lower.contains($0) }) {
                return true
            }
        }
        return Self.matchesHostList(patterns, host: host, port: port)
    }

    func shouldForceHTTPEngine(host: String, port: UInt16) -> Bool {
        lock.lock()
        let patterns = forceHTTPHosts
        lock.unlock()
        return Self.matchesHostList(patterns, host: host, port: port)
    }

    private static func matchesHostList(_ patterns: [String], host: String, port: UInt16) -> Bool {
        guard !patterns.isEmpty, !host.isEmpty else { return false }
        let h = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        var matched = false
        for raw in patterns {
            let negated = raw.hasPrefix("-")
            let body = negated ? String(raw.dropFirst()) : raw
            let patHost: String
            let patPort: UInt16?
            if let colon = body.lastIndex(of: ":"), let p = UInt16(body[body.index(after: colon)...]) {
                patHost = String(body[..<colon])
                patPort = p
            } else {
                patHost = body
                patPort = nil
            }
            if let patPort, patPort != 0, patPort != port { continue }
            let hostMatch: Bool
            if patHost == "*" {
                hostMatch = true
            } else if patHost.hasPrefix("*.") {
                let s = String(patHost.dropFirst(2))
                hostMatch = (h == s || h.hasSuffix("." + s))
            } else if patHost.hasPrefix(".") {
                let s = String(patHost.dropFirst())
                hostMatch = (h == s || h.hasSuffix("." + s))
            } else if patHost.contains("*") {
                let esc = NSRegularExpression.escapedPattern(for: patHost).replacingOccurrences(of: "\\*", with: ".*")
                hostMatch = h.range(of: "^\(esc)$", options: .regularExpression) != nil
            } else {
                hostMatch = (h == patHost)
            }
            if hostMatch {
                if negated { return false }
                matched = true
            }
        }
        return matched
    }

    /// 取某条连接已识别的协议名；没识别过返回 nil（调用方应调用 `identify`）。
    func cached(_ key: RuleHitStore.ConnKey) -> String?? {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries[key] else { return nil }
        return .some(e.name)
    }

    /// 单锁同时取已识别的协议名与主机名；未识别过返回 nil。
    func cachedInfo(_ key: RuleHitStore.ConnKey) -> (proto: String?, host: String?)? {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries[key] else { return nil }
        return (e.name, e.host)
    }

    /// 识别并缓存，单锁返回协议名与主机名。
    func identifyInfo(key: RuleHitStore.ConnKey,
                      payload: Data,
                      isTCP: Bool,
                      isSYN: Bool) -> (proto: String?, host: String?) {
        if isTCP && (isSYN || payload.isEmpty) {
            return (nil, nil)
        }
        let name = Self.sniff(payload: payload, isTCP: isTCP, port: key.dstPort)
        let host = Self.sniffHost(payload: payload, isTCP: isTCP)
        let nowNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        entries[key] = Entry(name: name, host: host, atNs: nowNs)
        sweepIfNeededLocked(nowNs: nowNs)
        lock.unlock()
        return (name, host)
    }

    /// 识别并缓存。返回协议名，识别不出返回 nil。
    ///
    /// - Parameters:
    ///   - payload: 该包传输层之后的数据。拿不到时传空，会记为「未识别」。
    ///   - tcpFlags: TCP 标志位；SYN 包必然没有 payload，不该当作判据。
    func identify(key: RuleHitStore.ConnKey,
                  payload: Data,
                  isTCP: Bool,
                  isSYN: Bool) -> String? {
        identifyInfo(key: key, payload: payload, isTCP: isTCP, isSYN: isSYN).proto
    }

    /// 协议识别本体。只看 payload 前缀，不做深解析。
    static func sniff(payload: Data, isTCP: Bool, port: UInt16) -> String? {
        payload.withUnsafeBytes { buf in
            if isTCP {
                // TLS：握手记录，0x16 = handshake，随后两字节是版本 0x03 0x0x。
                // HTTPS 就是跑在 TLS 上的 HTTP，流量层只能识别到 TLS。
                if buf.count >= 3, buf[0] == 0x16, buf[1] == 0x03 {
                    // TLS 里承载的可能是 HTTP/2、gRPC 等，但用户关心的是
                    // 「这是不是 HTTPS」，所以统一报 HTTPS。
                    return "HTTPS"
                }
                if looksLikeHTTP1(buf) { return "HTTP" }
                return "TCP"
            }

            // UDP
            if port == 53 { return "DNS" }
            if looksLikeSTUN(buf) { return "STUN" }
            if looksLikeQUIC(buf) { return "QUIC" }
            return "UDP"
        }
    }

    /// 从 TCP 首包恢复域名：TLS ClientHello 的 SNI 或 HTTP/1.x 的 Host。
    /// 解析失败返回 nil，绝不影响转发。
    static func sniffHost(payload: Data, isTCP: Bool) -> String? {
        guard isTCP, payload.count >= 8 else { return nil }
        return payload.withUnsafeBytes { buf in
            // 绝大多数流量是 TLS：优先按首字节判断，避免对二进制 ClientHello 做 HTTP 解析。
            if buf[0] == 0x16 && buf[1] == 0x03 {
                return tlsSNI(buf)
            }
            return httpHost(buf)
        }
    }

    private static let http1Marker: [UInt8] = Array(" HTTP/1.".utf8)
    private static let httpMethodPrefixes: [[UInt8]] = [
        Array("GET ".utf8), Array("POST ".utf8), Array("HEAD ".utf8),
        Array("PUT ".utf8), Array("DELETE ".utf8), Array("OPTIONS ".utf8),
        Array("PATCH ".utf8), Array("CONNECT ".utf8), Array("TRACE ".utf8),
    ]

    private static func containsBytes(_ buf: UnsafeRawBufferPointer,
                                      start: Int, end: Int,
                                      needle: [UInt8]) -> Bool {
        let n = needle.count
        guard n > 0, end - start >= n else { return false }
        let limit = end - n
        let first = needle[0]
        var i = start
        while i <= limit {
            if buf[i] == first {
                var matched = true
                for j in 1..<n {
                    if buf[i + j] != needle[j] {
                        matched = false
                        break
                    }
                }
                if matched { return true }
            }
            i += 1
        }
        return false
    }

    private static func httpHost(_ buf: UnsafeRawBufferPointer) -> String? {
        let limit = min(buf.count, 16 * 1024)
        // 找首行结束 (\r\n)
        var lineEnd = 0
        while lineEnd + 1 < limit {
            if buf[lineEnd] == 0x0D && buf[lineEnd + 1] == 0x0A { break }
            lineEnd += 1
        }
        guard lineEnd > 0,
              containsBytes(buf, start: 0, end: lineEnd, needle: http1Marker) else {
            return nil
        }

        // 逐行扫描头字段，只对 `host:` 行的取值做 String 构造，零整包解码与数组拆分。
        var lineStart = lineEnd + 2
        while lineStart < limit {
            var nextEnd = lineStart
            while nextEnd + 1 < limit {
                if buf[nextEnd] == 0x0D && buf[nextEnd + 1] == 0x0A { break }
                nextEnd += 1
            }
            // 空行标志着 HTTP 头部结束
            if nextEnd == lineStart { break }
            let actualEnd = (nextEnd + 1 < limit && buf[nextEnd] == 0x0D && buf[nextEnd + 1] == 0x0A)
                ? nextEnd : limit
            if actualEnd - lineStart >= 5,
               (buf[lineStart] | 0x20) == 0x68,     // 'h'
               (buf[lineStart + 1] | 0x20) == 0x6F, // 'o'
               (buf[lineStart + 2] | 0x20) == 0x73, // 's'
               (buf[lineStart + 3] | 0x20) == 0x74, // 't'
               buf[lineStart + 4] == 0x3A {         // ':'
                var vs = lineStart + 5
                var ve = actualEnd
                while vs < ve && (buf[vs] == 0x20 || buf[vs] == 0x09) { vs += 1 }
                while ve > vs && (buf[ve - 1] == 0x20 || buf[ve - 1] == 0x09) { ve -= 1 }
                guard vs < ve else { return nil }
                let slice = UnsafeRawBufferPointer(rebasing: buf[vs..<ve])
                var h = String(decoding: slice, as: UTF8.self).lowercased()
                // IPv6 字面量形如 [::1]:8080，端口分隔在 "]" 之后。
                if h.hasPrefix("[") {
                    guard let close = h.firstIndex(of: "]") else { return nil }
                    let inner = String(h[h.index(after: h.startIndex)..<close])
                    return inner.isEmpty ? nil : inner
                }
                if let colon = h.lastIndex(of: ":"), h.filter({ $0 == ":" }).count == 1 {
                    h = String(h[..<colon])
                }
                return sanitizeHost(h)
            }
            if actualEnd == limit { break }
            lineStart = actualEnd + 2
        }
        return nil
    }

    private static func tlsSNI(_ p: UnsafeRawBufferPointer) -> String? {
        guard p.count >= 5, p[0] == 0x16, p[1] == 0x03 else { return nil }
        let recLen = Int(p[3]) << 8 | Int(p[4])
        guard recLen > 0, 5 + recLen <= p.count else { return nil }
        var i = 5
        guard i + 4 <= p.count, p[i] == 0x01 else { return nil }
        let hsLen = Int(p[i + 1]) << 16 | Int(p[i + 2]) << 8 | Int(p[i + 3])
        i += 4
        let hsEnd = min(i + hsLen, p.count)
        guard i + 2 + 32 <= hsEnd else { return nil }
        i += 2 + 32                       // version + random
        guard i < hsEnd else { return nil }
        i += 1 + Int(p[i])                // session id
        guard i + 2 <= hsEnd else { return nil }
        let cipherLen = Int(p[i]) << 8 | Int(p[i + 1]); i += 2 + cipherLen
        guard i < hsEnd else { return nil }
        i += 1 + Int(p[i])                // compression
        guard i + 2 <= hsEnd else { return nil }
        let extLen = Int(p[i]) << 8 | Int(p[i + 1]); i += 2
        let extEnd = min(i + extLen, hsEnd)
        while i + 4 <= extEnd {
            let type = Int(p[i]) << 8 | Int(p[i + 1])
            let len = Int(p[i + 2]) << 8 | Int(p[i + 3])
            i += 4
            guard i + len <= extEnd else { return nil }
            if type == 0 {
                var j = i
                guard j + 2 <= i + len else { return nil }
                let listLen = Int(p[j]) << 8 | Int(p[j + 1]); j += 2
                let listEnd = min(j + listLen, i + len)
                while j + 3 <= listEnd {
                    let nameType = p[j]
                    let nameLen = Int(p[j + 1]) << 8 | Int(p[j + 2])
                    j += 3
                    guard j + nameLen <= listEnd else { return nil }
                    if nameType == 0 {
                        let slice = UnsafeRawBufferPointer(rebasing: p[j..<(j + nameLen)])
                        return sanitizeHost(String(decoding: slice, as: UTF8.self))
                    }
                    j += nameLen
                }
            }
            i += len
        }
        return nil
    }

    private static func sanitizeHost(_ raw: String) -> String? {
        let h = raw.trimmingCharacters(in: CharacterSet(charactersIn: ". "))
            .lowercased()
        guard !h.isEmpty, h.count <= 253,
              h.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" })
        else { return nil }
        return h
    }

    /// 明文 HTTP/1.x 请求行，如 `GET / HTTP/1.1`。
    ///
    /// 只认标准方法 + 空格 + 路径 + 空格 + `HTTP/1.`。宁可漏判（退回 TCP，
    /// 规则仍能按 TCP 命中），也不要误判——误判会让 `PROTOCOL,HTTP` 抓到
    /// 不该抓的流量。
    private static func looksLikeHTTP1(_ p: UnsafeRawBufferPointer) -> Bool {
        guard p.count >= 16 else { return false }
        var methodMatched = false
        for prefix in httpMethodPrefixes {
            let n = prefix.count
            if p.count >= n {
                var ok = true
                for i in 0..<n {
                    if p[i] != prefix[i] { ok = false; break }
                }
                if ok { methodMatched = true; break }
            }
        }
        guard methodMatched else { return false }
        // 请求行里应当出现 " HTTP/1."
        return containsBytes(p, start: 0, end: min(p.count, 128), needle: http1Marker)
    }

    /// STUN：RFC 5389 固定头部。
    ///
    /// - 前两位必须为 0（消息类型的高 2 位）
    /// - 字节 4...7 是 magic cookie 0x2112A442
    private static func looksLikeSTUN(_ p: UnsafeRawBufferPointer) -> Bool {
        guard p.count >= 20 else { return false }
        guard p[0] & 0xC0 == 0 else { return false }
        return p[4] == 0x21 && p[5] == 0x12 && p[6] == 0xA4 && p[7] == 0x42
    }

    /// QUIC：长首部（Initial / 0-RTT / Handshake）且版本号非 0。
    ///
    /// 首位 bit7 = 1 表示长首部，bit6-5 是类型，随后 4 字节版本号。
    /// 版本 0 是 Version Negotiation，不算有效连接。
    private static func looksLikeQUIC(_ p: UnsafeRawBufferPointer) -> Bool {
        guard p.count >= 5 else { return false }
        guard p[0] & 0x80 != 0 else { return false }
        // 长首部要求首字节低 4 位的包号长度 ≤ 4，实际实现里是 1...4
        let version = (UInt32(p[1]) << 24) | (UInt32(p[2]) << 16)
                    | (UInt32(p[3]) << 8) | UInt32(p[4])
        return version != 0
    }

    private func sweepIfNeededLocked(nowNs: UInt64) {
        guard nowNs &- lastSweepNs >= Self.sweepIntervalNs else { return }
        lastSweepNs = nowNs
        entries = entries.filter { nowNs &- $0.value.atNs < Self.entryTTLNs }
        if entries.count > Self.maxEntries {
            let keep = entries.sorted { $0.value.atNs > $1.value.atNs }
                .prefix(Self.maxEntries / 2)
            entries = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
        }
    }

    /// 计数清零时一并清掉（连接表也是那时清空的）。
    func reset() {
        lock.lock(); defer { lock.unlock() }
        entries.removeAll()
    }
}
