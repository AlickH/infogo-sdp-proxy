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
    /// 条目存活时间。连接结束后不再需要，靠它兜住异常断开。
    private static let entryTTL: TimeInterval = 300

    private struct Entry {
        let name: String?
        let host: String?
        let at: Date
    }

    private var entries: [RuleHitStore.ConnKey: Entry] = [:]
    private let lock = NSLock()
    private var lastSweep = Date()

    private init() {}

    /// 取某条连接已识别的协议名；没识别过返回 nil（调用方应调用 `identify`）。
    func cached(_ key: RuleHitStore.ConnKey) -> String?? {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries[key] else { return nil }
        return .some(e.name)
    }

    func cachedHost(_ key: RuleHitStore.ConnKey) -> String?? {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries[key] else { return nil }
        return .some(e.host)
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
        // 没有 payload 的包（SYN、纯 ACK）不能用于识别，也不能据此断言
        // 「这条连接没协议」——真正的数据包还没到。
        if isTCP && (isSYN || payload.isEmpty) {
            return nil
        }

        let name = Self.sniff(payload: payload, isTCP: isTCP, port: key.dstPort)
        let host = Self.sniffHost(payload: payload, isTCP: isTCP)

        lock.lock()
        entries[key] = Entry(name: name, host: host, at: Date())
        sweepIfNeededLocked()
        lock.unlock()
        return name
    }

    /// 协议识别本体。只看 payload 前缀，不做深解析。
    static func sniff(payload: Data, isTCP: Bool, port: UInt16) -> String? {
        // 统一先归一到零基：外部若传切片，按固定偏移读会读到原包偏移。
        // ProtocolSniffer 的自测都传零基 Data，但真实调用链上宁可多一次
        // 拷贝也不能崩——扩展一崩整条隧道就断。
        let payload = payload.startIndex == 0 ? payload : Data(payload)

        if isTCP {
            // TLS：握手记录，0x16 = handshake，随后两字节是版本 0x03 0x0x。
            // HTTPS 就是跑在 TLS 上的 HTTP，流量层只能识别到 TLS。
            if payload.count >= 3, payload[0] == 0x16, payload[1] == 0x03 {
                // TLS 里承载的可能是 HTTP/2、gRPC 等，但用户关心的是
                // 「这是不是 HTTPS」，所以统一报 HTTPS。
                return "HTTPS"
            }
            if looksLikeHTTP1(payload) { return "HTTP" }
            return "TCP"
        }

        // UDP
        if port == 53 { return "DNS" }
        if looksLikeSTUN(payload) { return "STUN" }
        if looksLikeQUIC(payload) { return "QUIC" }
        return "UDP"
    }

    /// 从 TCP 首包恢复域名：HTTP/1.x 的 Host 或 TLS ClientHello 的 SNI。
    /// 解析失败返回 nil，绝不影响转发。
    static func sniffHost(payload: Data, isTCP: Bool) -> String? {
        guard isTCP else { return nil }
        let p = payload.startIndex == 0 ? payload : Data(payload)
        guard p.count >= 8 else { return nil }
        if let host = httpHost(p) { return host }
        return tlsSNI(p)
    }

    private static func httpHost(_ p: Data) -> String? {
        guard let text = String(data: p.prefix(16 * 1024), encoding: .utf8) else { return nil }
        let head = text.components(separatedBy: "\r\n")
        guard let first = head.first, first.contains(" HTTP/1.") else { return nil }
        for line in head.dropFirst() where line.lowercased().hasPrefix("host:") {
            var h = String(line.dropFirst("host:".count))
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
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
        return nil
    }

    private static func tlsSNI(_ p: Data) -> String? {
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
                        let data = p[j..<j + nameLen]
                        return sanitizeHost(String(decoding: data, as: UTF8.self))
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
    private static func looksLikeHTTP1(_ p: Data) -> Bool {
        guard p.count >= 16 else { return false }
        let methods = ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                       "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "]
        guard let head = String(bytes: p.prefix(16), encoding: .utf8),
              methods.contains(where: { head.hasPrefix($0) }) else { return false }
        // 请求行里应当出现 " HTTP/1."
        guard let text = String(bytes: p.prefix(128), encoding: .utf8) else { return false }
        return text.contains(" HTTP/1.")
    }

    /// STUN：RFC 5389 固定头部。
    ///
    /// - 前两位必须为 0（消息类型的高 2 位）
    /// - 字节 4...7 是 magic cookie 0x2112A442
    private static func looksLikeSTUN(_ p: Data) -> Bool {
        guard p.count >= 20 else { return false }
        guard p[0] & 0xC0 == 0 else { return false }
        return p[4] == 0x21 && p[5] == 0x12 && p[6] == 0xA4 && p[7] == 0x42
    }

    /// QUIC：长首部（Initial / 0-RTT / Handshake）且版本号非 0。
    ///
    /// 首位 bit7 = 1 表示长首部，bit6-5 是类型，随后 4 字节版本号。
    /// 版本 0 是 Version Negotiation，不算有效连接。
    private static func looksLikeQUIC(_ p: Data) -> Bool {
        guard p.count >= 5 else { return false }
        guard p[0] & 0x80 != 0 else { return false }
        // 长首部要求首字节低 4 位的包号长度 ≤ 4，实际实现里是 1...4
        let version = (UInt32(p[1]) << 24) | (UInt32(p[2]) << 16)
                    | (UInt32(p[3]) << 8) | UInt32(p[4])
        return version != 0
    }

    private func sweepIfNeededLocked() {
        let now = Date()
        guard now.timeIntervalSince(lastSweep) >= 30 else { return }
        lastSweep = now
        entries = entries.filter { now.timeIntervalSince($0.value.at) < Self.entryTTL }
        if entries.count > Self.maxEntries {
            let keep = entries.sorted { $0.value.at > $1.value.at }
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
