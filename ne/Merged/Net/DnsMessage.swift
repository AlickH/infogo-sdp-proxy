import Foundation

/// DNS 报文的解析与组装。
///
/// 只做代理需要的最小集：解析查询的 QNAME、解析响应的 A 记录、改写响应。
/// 不做 DNSSEC、不做 EDNS 完整协商、不解析除 A/AAAA/CNAME 外的记录类型。
///
/// 为什么自己实现而不引三方库：DNS 报文格式简单（RFC 1035），
/// 需要的字段就几个；引一个库反而要处理它做得到的各种边缘情况。
enum DnsMessage {

    // MARK: - 查询

    /// 从查询报文里取出 (域名, 类型)。
    /// 解析失败返回 nil——调用方应原样转发，不做干预。
    static func parseQuestion(_ data: Data) -> (name: String, qtype: UInt16)? {
        data.withUnsafeBytes { raw in
            guard raw.count >= 12 else { return nil }
            // 问题数必须恰好 1：多问题在现实中不存在，遇到就放弃干预
            guard be16Raw(raw, 4) == 1 else { return nil }

            var offset = 12
            guard let name = readNameRaw(raw, &offset) else { return nil }
            guard offset + 4 <= raw.count else { return nil }
            let qtype = be16Raw(raw, offset)
            return (name, qtype)
        }
    }

    // MARK: - 响应

    /// 一条 A 记录的解析结果
    struct Answer {
        let name: String
        let ip: String
        let ttl: UInt32
    }

    /// 从响应里取出所有 A 记录（IPv4）。
    ///
    /// CNAME 链会被跟随：查询 `www.google.com` 可能先返回
    /// `www.google.com → CNAME → www.google.com.lcdn...`，
    /// 真正的 A 记录挂在 CNAME 目标上。这里把所有 A 记录都收下，
    /// 不区分它属于哪个名字——对「记录 IP 与域名的关系」而言，
    /// 它们都是这次查询的有效结果。
    static func parseAnswers(_ data: Data) -> [Answer] {
        data.withUnsafeBytes { raw in
            guard raw.count >= 12 else { return [] }
            let qdcount = Int(be16Raw(raw, 4))
            let ancount = Int(be16Raw(raw, 6))
            guard ancount > 0 else { return [] }

            var offset = 12
            // 跳过问题区（零 String 分配）
            for _ in 0..<qdcount {
                guard skipNameRaw(raw, &offset) else { return [] }
                offset += 4  // qtype + qclass
                guard offset <= raw.count else { return [] }
            }

            var out: [Answer] = []
            out.reserveCapacity(min(ancount, 16))
            for _ in 0..<ancount {
                guard let name = readNameRaw(raw, &offset) else { break }
                guard offset + 10 <= raw.count else { break }
                let type = be16Raw(raw, offset)
                let ttl = be32Raw(raw, offset + 4)
                let rdlen = Int(be16Raw(raw, offset + 8))
                offset += 10
                guard offset + rdlen <= raw.count else { break }

                if type == 1, rdlen == 4 {  // A
                    let ip = "\(raw[offset]).\(raw[offset + 1]).\(raw[offset + 2]).\(raw[offset + 3])"
                    out.append(Answer(name: name, ip: ip, ttl: ttl))
                } else if type == 28, rdlen == 16 {  // AAAA
                    var addr = in6_addr()
                    withUnsafeMutableBytes(of: &addr) { dst in
                        if let base = raw.baseAddress {
                            memcpy(dst.baseAddress, base.advanced(by: offset), 16)
                        }
                    }
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        out.append(Answer(name: name, ip: String(cString: buf), ttl: ttl))
                    }
                }
                offset += rdlen
            }
            return out
        }
    }

    /// 零分配判断响应的 A 记录中是否包含 `198.18.0.0/16` 假 IP 段地址。
    static func containsFakeIPv4Answer(_ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            guard raw.count >= 12 else { return false }
            let qdcount = Int(be16Raw(raw, 4))
            let ancount = Int(be16Raw(raw, 6))
            guard ancount > 0 else { return false }

            var offset = 12
            for _ in 0..<qdcount {
                guard skipNameRaw(raw, &offset) else { return false }
                offset += 4
                guard offset <= raw.count else { return false }
            }
            for _ in 0..<ancount {
                guard skipNameRaw(raw, &offset) else { break }
                guard offset + 10 <= raw.count else { break }
                let type = be16Raw(raw, offset)
                let rdlen = Int(be16Raw(raw, offset + 8))
                offset += 10
                guard offset + rdlen <= raw.count else { break }
                if type == 1, rdlen == 4, raw[offset] == 198, raw[offset + 1] == 18 {
                    return true
                }
                offset += rdlen
            }
            return false
        }
    }

    /// 响应里的返回码（RCODE）。0 = NOERROR，3 = NXDOMAIN。
    static func responseCode(_ data: Data) -> UInt8? {
        guard data.count >= 12 else { return nil }
        return data[data.startIndex + 3] & 0x0F
    }

    /// 把响应改写为「指定 IP 的 A 记录」（单次 `Data(count:)` 分配，零中间数组）。
    ///
    /// 用于 fake-IP：把上游返回的任何 A 记录替换成我们分配的假地址。
    /// 做法是保留原报文前半部分（头 + 问题），然后重写答案区——
    /// 这样应用拿到的 TD 与问题都与原始一致。
    ///
    /// - Parameter ttl: 假 IP 的 TTL。给短一些（如 60s），
    ///   让应用较快重新查询，映射表回收更及时。
    static func rewriteARecord(_ query: Data, ip: String, ttl: UInt32 = 60) -> Data? {
        guard let octets = ipv4Octets(ip) else { return nil }
        return query.withUnsafeBytes { raw -> Data? in
            guard raw.count >= 12, be16Raw(raw, 4) == 1 else { return nil }
            var offset = 12
            guard skipNameRaw(raw, &offset), offset + 4 <= raw.count else { return nil }
            let qEnd = offset + 4
            let totalLen = qEnd + 16
            var out = Data(count: totalLen)
            out.withUnsafeMutableBytes { dstRaw in
                guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let src = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                memcpy(dst, src, qEnd)
                dst[2] = (dst[2] | 0x80) & 0xFB     // QR = 1, TC = 0
                dst[3] = 0x80                       // RA = 1, RCODE = 0 (NOERROR)
                dst[6] = 0x00; dst[7] = 0x01        // ANCOUNT = 1
                dst[8] = 0; dst[9] = 0              // NSCOUNT = 0
                dst[10] = 0; dst[11] = 0            // ARCOUNT = 0
                // 答案：名字指针 0xC00C, TYPE=A, CLASS=IN, TTL, RDLENGTH=4, RDATA
                dst[qEnd] = 0xC0; dst[qEnd + 1] = 0x0C
                dst[qEnd + 2] = 0x00; dst[qEnd + 3] = 0x01
                dst[qEnd + 4] = 0x00; dst[qEnd + 5] = 0x01
                dst[qEnd + 6] = UInt8((ttl >> 24) & 0xFF)
                dst[qEnd + 7] = UInt8((ttl >> 16) & 0xFF)
                dst[qEnd + 8] = UInt8((ttl >> 8) & 0xFF)
                dst[qEnd + 9] = UInt8(ttl & 0xFF)
                dst[qEnd + 10] = 0x00; dst[qEnd + 11] = 0x04
                dst[qEnd + 12] = octets[0]
                dst[qEnd + 13] = octets[1]
                dst[qEnd + 14] = octets[2]
                dst[qEnd + 15] = octets[3]
            }
            return out
        }
    }

    /// 把响应改写为「指定 IPv6 的 AAAA 记录」（TYPE=28, CLASS=1, RDLENGTH=16, RDATA=16B）。
    static func rewriteAAAARecord(_ query: Data, ip6: [UInt8], ttl: UInt32 = 60) -> Data? {
        guard ip6.count == 16 else { return nil }
        return query.withUnsafeBytes { raw -> Data? in
            guard raw.count >= 12, be16Raw(raw, 4) == 1 else { return nil }
            var offset = 12
            guard skipNameRaw(raw, &offset), offset + 4 <= raw.count else { return nil }
            let qEnd = offset + 4
            let totalLen = qEnd + 28
            var out = Data(count: totalLen)
            out.withUnsafeMutableBytes { dstRaw in
                guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let src = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                memcpy(dst, src, qEnd)
                dst[2] = (dst[2] | 0x80) & 0xFB     // QR = 1, TC = 0
                dst[3] = 0x80                       // RA = 1, RCODE = 0 (NOERROR)
                dst[6] = 0x00; dst[7] = 0x01        // ANCOUNT = 1
                dst[8] = 0; dst[9] = 0              // NSCOUNT = 0
                dst[10] = 0; dst[11] = 0            // ARCOUNT = 0
                // 答案：名字指针 0xC00C, TYPE=AAAA(28), CLASS=IN(1), TTL, RDLENGTH=16, RDATA=16B
                dst[qEnd] = 0xC0; dst[qEnd + 1] = 0x0C
                dst[qEnd + 2] = 0x00; dst[qEnd + 3] = 0x1C
                dst[qEnd + 4] = 0x00; dst[qEnd + 5] = 0x01
                dst[qEnd + 6] = UInt8((ttl >> 24) & 0xFF)
                dst[qEnd + 7] = UInt8((ttl >> 16) & 0xFF)
                dst[qEnd + 8] = UInt8((ttl >> 8) & 0xFF)
                dst[qEnd + 9] = UInt8(ttl & 0xFF)
                dst[qEnd + 10] = 0x00; dst[qEnd + 11] = 0x10
                for i in 0..<16 {
                    dst[qEnd + 12 + i] = ip6[i]
                }
            }
            return out
        }
    }

    /// 构造一个 SERVFAIL 响应（上游查不到 / 超时时用）。
    ///
    /// 必须回一个明确的失败，而不是不发包：应用侧的超时通常在十几秒
    /// 量级，期间所有依赖解析的连接都会卡住，观感就是「网断了」。
    /// SERVFAIL 让应用立刻知道这次失败、可以立即重试或走备用。
    static func servfail(query: Data) -> Data? {
        query.withUnsafeBytes { raw -> Data? in
            guard raw.count >= 12 else { return nil }
            var offset = 12
            let copyLen: Int
            if skipNameRaw(raw, &offset), offset + 4 <= raw.count {
                copyLen = offset + 4
            } else {
                copyLen = 12
            }
            var out = Data(count: copyLen)
            out.withUnsafeMutableBytes { dstRaw in
                guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let src = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                memcpy(dst, src, copyLen)
                dst[2] |= 0x80
                dst[3] = (dst[3] & 0xF0) | 0x02     // RCODE = 2 (SERVFAIL)
                if copyLen == 12 {
                    dst[4] = 0; dst[5] = 0
                }
                dst[6] = 0; dst[7] = 0
                dst[8] = 0; dst[9] = 0
                dst[10] = 0; dst[11] = 0
            }
            return out
        }
    }

    /// 构造一个 DNS 查询报文（默认 A=1，可传 AAAA=28）
    static func buildQuery(_ domain: String, qtype: UInt16 = 1) -> Data {
        let txid = UInt16.random(in: 0...UInt16.max)
        var d = Data(capacity: 18 + domain.utf8.count)
        d.append(contentsOf: [
            UInt8(txid >> 8), UInt8(txid & 0xFF),
            0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ])
        for label in domain.split(separator: ".") {
            let utf8 = Array(label.utf8.prefix(63))
            guard !utf8.isEmpty else { continue }
            d.append(UInt8(utf8.count))
            d.append(contentsOf: utf8)
        }
        d.append(0)
        d.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
        return d
    }

    // MARK: - 工具

    /// 零分配跳过压缩/非压缩域名，仅推进 `offset`。
    @inline(__always)
    private static func skipNameRaw(_ raw: UnsafeRawBufferPointer, _ offset: inout Int) -> Bool {
        var cursor = offset
        var guardCount = 0
        while cursor < raw.count {
            guardCount += 1
            if guardCount > 128 { return false }
            let len = raw[cursor]
            if len == 0 {
                offset = cursor + 1
                return true
            }
            if (len & 0xC0) == 0xC0 {
                guard cursor + 1 < raw.count else { return false }
                offset = cursor + 2
                return true
            }
            guard (len & 0xC0) == 0 else { return false }
            let n = Int(len)
            guard cursor + 1 + n <= raw.count else { return false }
            cursor += 1 + n
        }
        return false
    }

    /// 单次构造结果 `String` 读取域名（支持压缩指针，避免多 label 中间 String 数组分配）。
    private static func readNameRaw(_ raw: UnsafeRawBufferPointer, _ offset: inout Int) -> String? {
        var buf: [UInt8] = []
        buf.reserveCapacity(64)
        var jumped = false
        var cursor = offset
        var guardCount = 0

        while cursor < raw.count {
            guardCount += 1
            if guardCount > 128 { return nil }   // 防环

            let len = raw[cursor]
            if len == 0 {
                cursor += 1
                if !jumped { offset = cursor }
                return buf.isEmpty ? "" : String(decoding: buf, as: UTF8.self)
            }
            if len & 0xC0 == 0xC0 {
                guard cursor + 1 < raw.count else { return nil }
                let ptr = (Int(len & 0x3F) << 8) | Int(raw[cursor + 1])
                if !jumped {
                    offset = cursor + 2
                    jumped = true
                }
                cursor = ptr
                continue
            }
            guard (len & 0xC0) == 0 else { return nil }
            let n = Int(len)
            guard cursor + 1 + n <= raw.count else { return nil }
            let added = buf.isEmpty ? n : (n + 1)
            guard buf.count + added <= 255 else { return nil }
            if !buf.isEmpty { buf.append(0x2E) } // '.'
            let start = cursor + 1
            for i in 0..<n { buf.append(raw[start + i]) }
            cursor = start + n
        }
        return nil
    }

    @inline(__always)
    private static func be16Raw(_ raw: UnsafeRawBufferPointer, _ i: Int) -> UInt16 {
        guard i + 1 < raw.count else { return 0 }
        return (UInt16(raw[i]) << 8) | UInt16(raw[i + 1])
    }

    @inline(__always)
    private static func be32Raw(_ raw: UnsafeRawBufferPointer, _ i: Int) -> UInt32 {
        guard i + 3 < raw.count else { return 0 }
        return (UInt32(raw[i]) << 24) | (UInt32(raw[i + 1]) << 16)
             | (UInt32(raw[i + 2]) << 8) | UInt32(raw[i + 3])
    }

    /// 读取（可能带压缩指针的）域名。
    /// 指针实现见 RFC 1035 4.1.4：高两位为 11 时表示偏移。
    static func readName(_ data: Data, _ offset: inout Int) -> String? {
        data.withUnsafeBytes { raw in
            readNameRaw(raw, &offset)
        }
    }

    static func be16(_ data: Data, _ i: Int) -> UInt16 {
        guard i + 1 < data.count else { return 0 }
        let base = data.startIndex + i
        return (UInt16(data[base]) << 8) | UInt16(data[base + 1])
    }

    static func be32(_ data: Data, _ i: Int) -> UInt32 {
        guard i + 3 < data.count else { return 0 }
        let base = data.startIndex + i
        return (UInt32(data[base]) << 24) | (UInt32(data[base + 1]) << 16)
             | (UInt32(data[base + 2]) << 8) | UInt32(data[base + 3])
    }

    static func ipv4Octets(_ s: String) -> [UInt8]? {
        var a = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &a) }) == 1 else { return nil }
        return withUnsafeBytes(of: a.s_addr) { Array($0) }
    }
}


extension DnsMessage {
    /// 构造一个 NODATA 应答：保留 ID 和问题区，ANCOUNT/NSCOUNT/ARCOUNT=0。
    /// 用于代理域的 AAAA 查询：我们只有 IPv4 fake-IP，不能把真实 IPv6
    /// 交给应用，否则应用会优先走 IPv6、绕过代理或卡在 TUN 里等超时。
    static func noDataResponse(_ query: Data) -> Data? {
        query.withUnsafeBytes { raw -> Data? in
            guard raw.count >= 12 else { return nil }
            let qdcount = Int(be16Raw(raw, 4))
            var offset = 12
            for _ in 0..<qdcount {
                guard skipNameRaw(raw, &offset), offset + 4 <= raw.count else { return nil }
                offset += 4
            }
            var out = Data(count: offset)
            out.withUnsafeMutableBytes { dstRaw in
                guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let src = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                memcpy(dst, src, offset)
                dst[2] = 0x81            // QR=1, RD=1
                dst[3] = 0x80            // RA=1, rcode=0
                dst[6] = 0; dst[7] = 0   // ANCOUNT = 0
                dst[8] = 0; dst[9] = 0   // NSCOUNT = 0
                dst[10] = 0; dst[11] = 0 // ARCOUNT = 0
            }
            return out
        }
    }

    /// 解析首个 Question 的 (name, qtype, qclass)。
    static func parseQuestionFull(_ data: Data) -> (name: String, qtype: UInt16, qclass: UInt16)? {
        guard data.count >= 12, be16(data, 4) >= 1 else { return nil }
        return data.withUnsafeBytes { raw -> (String, UInt16, UInt16)? in
            var off = 12
            guard let name = readNameRaw(raw, &off), off + 4 <= raw.count else { return nil }
            let qtype = be16Raw(raw, off)
            let qclass = be16Raw(raw, off + 2)
            return (name, qtype, qclass)
        }
    }

    /// 提取 DNS 应答的缓存 TTL 与可缓存性。
    /// - 不缓存 TC=1 截断应答、SERVFAIL/REFUSED/FORMERR/NOTIMP。
    /// - 正缓存取 Answer 段非 OPT RR 最小 TTL（范围 1...86400）。
    /// - 负缓存（NXDOMAIN / NODATA）取 Authority 段 SOA minimum（缺失则 30s，上限 300s）。
    static func extractCacheTTL(_ response: Data) -> (ttl: UInt32, cacheable: Bool)? {
        guard response.count >= 12 else { return nil }
        let flags = be16(response, 2)
        let isTC = (flags & 0x0200) != 0
        let rcode = flags & 0x000F
        if isTC || (rcode != 0 && rcode != 3) {
            return (0, false)
        }
        let qdCount = Int(be16(response, 4))
        let anCount = Int(be16(response, 6))
        let nsCount = Int(be16(response, 8))

        return response.withUnsafeBytes { raw -> (UInt32, Bool)? in
            var off = 12
            for _ in 0..<qdCount {
                guard skipNameRaw(raw, &off), off + 4 <= raw.count else { return nil }
                off += 4
            }
            if anCount > 0 {
                var minTTL: UInt32?
                for _ in 0..<anCount {
                    guard skipNameRaw(raw, &off), off + 10 <= raw.count else { break }
                    let rrType = be16Raw(raw, off)
                    let ttl = be32Raw(raw, off + 4)
                    let rdLen = Int(be16Raw(raw, off + 8))
                    off += 10
                    guard off + rdLen <= raw.count else { break }
                    off += rdLen
                    if rrType == 41 { continue }
                    minTTL = min(minTTL ?? ttl, ttl)
                }
                let finalTTL = min(86400, max(1, minTTL ?? 60))
                return (finalTTL, true)
            } else {
                // 跳过 remaining anCount=0，扫 Authority 段找 SOA (type 6)
                var negTTL: UInt32 = 30
                for _ in 0..<nsCount {
                    guard skipNameRaw(raw, &off), off + 10 <= raw.count else { break }
                    let rrType = be16Raw(raw, off)
                    let rrTTL = be32Raw(raw, off + 4)
                    let rdLen = Int(be16Raw(raw, off + 8))
                    off += 10
                    guard off + rdLen <= raw.count else { break }
                    if rrType == 6 {
                        var soaOff = off
                        let soaEnd = off + rdLen
                        if skipNameRaw(raw, &soaOff),
                           soaOff < soaEnd,
                           skipNameRaw(raw, &soaOff),
                           soaOff + 20 <= soaEnd {
                            let minimum = be32Raw(raw, soaOff + 16)
                            negTTL = min(rrTTL, minimum)
                        }
                        break
                    }
                    off += rdLen
                }
                let finalTTL = min(300, max(1, negTTL))
                return (finalTTL, true)
            }
        }
    }

    /// 改写事务 ID 并递减所有非 OPT (type 41) RR 的 TTL（或强制设为 `forceTTL`）。
    static func rewriteIDAndDecrementTTL(_ response: Data,
                                         txID: UInt16,
                                         elapsedSeconds: UInt32,
                                         forceTTL: UInt32? = nil) -> Data {
        guard response.count >= 12 else { return response }
        var out = Data(response)
        let base = out.startIndex
        out[base] = UInt8(txID >> 8)
        out[base + 1] = UInt8(txID & 0xFF)

        let qdCount = Int(be16(out, 4))
        let totalRRs = Int(be16(out, 6)) + Int(be16(out, 8)) + Int(be16(out, 10))
        guard totalRRs > 0 else { return out }

        var ttlPatches: [(offset: Int, value: UInt32)] = []
        out.withUnsafeBytes { raw in
            var off = 12
            for _ in 0..<qdCount {
                guard skipNameRaw(raw, &off), off + 4 <= raw.count else { return }
                off += 4
            }
            for _ in 0..<totalRRs {
                guard skipNameRaw(raw, &off), off + 10 <= raw.count else { return }
                let rrType = be16Raw(raw, off)
                let oldTTL = be32Raw(raw, off + 4)
                let rdLen = Int(be16Raw(raw, off + 8))
                if rrType != 41 {
                    let newTTL = forceTTL ?? (oldTTL > elapsedSeconds ? oldTTL - elapsedSeconds : 1)
                    ttlPatches.append((off + 4, newTTL))
                }
                off += 10
                guard off + rdLen <= raw.count else { return }
                off += rdLen
            }
        }
        for patch in ttlPatches {
            let p = base + patch.offset
            out[p] = UInt8((patch.value >> 24) & 0xFF)
            out[p + 1] = UInt8((patch.value >> 16) & 0xFF)
            out[p + 2] = UInt8((patch.value >> 8) & 0xFF)
            out[p + 3] = UInt8(patch.value & 0xFF)
        }
        return out
    }
}
