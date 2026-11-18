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
        guard data.count >= 12 else { return nil }
        // 问题数必须恰好 1：多问题在现实中不存在，遇到就放弃干预
        guard be16(data, 4) == 1 else { return nil }

        var offset = 12
        guard let name = readName(data, &offset) else { return nil }
        guard offset + 4 <= data.count else { return nil }
        let qtype = be16(data, offset)
        return (name, qtype)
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
        guard data.count >= 12 else { return [] }
        let qdcount = Int(be16(data, 4))
        let ancount = Int(be16(data, 6))
        guard ancount > 0 else { return [] }

        var offset = 12
        // 跳过问题区
        for _ in 0..<qdcount {
            guard readName(data, &offset) != nil else { return [] }
            offset += 4  // qtype + qclass
            guard offset <= data.count else { return [] }
        }

        var out: [Answer] = []
        for _ in 0..<ancount {
            guard let name = readName(data, &offset) else { break }
            guard offset + 10 <= data.count else { break }
            let type = be16(data, offset)
            let ttl = be32(data, offset + 4)
            let rdlen = Int(be16(data, offset + 8))
            offset += 10
            guard offset + rdlen <= data.count else { break }

            if type == 1, rdlen == 4 {  // A
                let ip = "\(data[offset]).\(data[offset+1]).\(data[offset+2]).\(data[offset+3])"
                out.append(Answer(name: name, ip: ip, ttl: ttl))
            }
            offset += rdlen
        }
        return out
    }

    /// 响应里的返回码（RCODE）。0 = NOERROR，3 = NXDOMAIN。
    static func responseCode(_ data: Data) -> UInt8? {
        guard data.count >= 12 else { return nil }
        return data[3] & 0x0F
    }

    /// 把响应改写为「指定 IP 的 A 记录」。
    ///
    /// 用于 fake-IP：把上游返回的任何 A 记录替换成我们分配的假地址。
    /// 做法是保留原报文前半部分（头 + 问题），然后重写答案区——
    /// 这样应用拿到的 TD 与问题都与原始一致。
    ///
    /// - Parameter ttl: 假 IP 的 TTL。给短一些（如 60s），
    ///   让应用较快重新查询，映射表回收更及时。
    static func rewriteARecord(_ query: Data, ip: String, ttl: UInt32 = 60) -> Data? {
        guard query.count >= 12, be16(query, 4) == 1 else { return nil }
        guard let octets = ipv4Octets(ip) else { return nil }

        // 头：把 QR 置 1（响应）、ANCOUNT 置 1
        var out = Array(query[0..<12])
        out[2] |= 0x80          // QR = 1 (response)
        out[2] &= 0xFB          // 保持 RD，清掉 TC
        out[3] = (out[3] & 0xF0) | 0x00   // RCODE = 0 (NOERROR)
        out[6] = 0x00; out[7] = 0x01      // ANCOUNT = 1
        out[8] = 0; out[9] = 0            // NSCOUNT
        out[10] = 0; out[11] = 0          // ARCOUNT

        // 问题区原样复制
        var offset = 12
        guard readName(query, &offset) != nil, offset + 4 <= query.count else { return nil }
        out.append(contentsOf: query[12..<(offset + 4)])
        let questionEnd = out.count

        // 答案：指向问题的名字指针（0xC00C），TYPE=A，CLASS=IN
        out.append(contentsOf: [0xC0, 0x0C])
        out.append(contentsOf: [0x00, 0x01])          // TYPE = A
        out.append(contentsOf: [0x00, 0x01])          // CLASS = IN
        let t = ttl
        out.append(contentsOf: [UInt8(t >> 24), UInt8((t >> 16) & 0xFF),
                                UInt8((t >> 8) & 0xFF), UInt8(t & 0xFF)])
        out.append(contentsOf: [0x00, 0x04])          // RDLENGTH = 4
        out.append(contentsOf: octets)

        _ = questionEnd
        return Data(out)
    }

    /// 构造一个 SERVFAIL 响应（上游查不到 / 超时时用）。
    ///
    /// 必须回一个明确的失败，而不是不发包：应用侧的超时通常在十几秒
    /// 量级，期间所有依赖解析的连接都会卡住，观感就是「网断了」。
    /// SERVFAIL 让应用立刻知道这次失败、可以立即重试或走备用。
    static func servfail(query: Data) -> Data? {
        guard query.count >= 12 else { return nil }
        var out = Array(query[0..<12])
        out[2] |= 0x80                        // QR = 1
        out[3] = (out[3] & 0xF0) | 0x02       // RCODE = 2 (SERVFAIL)
        out[6] = 0; out[7] = 0                // ANCOUNT
        out[8] = 0; out[9] = 0                // NSCOUNT
        out[10] = 0; out[11] = 0              // ARCOUNT

        // 保留问题区
        var offset = 12
        guard readName(query, &offset) != nil, offset + 4 <= query.count else {
            return Data(out)
        }
        out.append(contentsOf: query[12..<(offset + 4)])
        return Data(out)
    }

    /// 构造一个 A 查询报文
    static func buildQuery(_ domain: String) -> Data {
        var d = Data([0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00])
        for label in domain.split(separator: ".") {
            d.append(UInt8(label.count))
            d.append(contentsOf: Array(label.utf8))
        }
        d.append(0)
        d.append(contentsOf: [0x00,0x01, 0x00,0x01])
        return d
    }

    // MARK: - 工具

    /// 读取（可能带压缩指针的）域名。
    /// 指针实现见 RFC 1035 4.1.4：高两位为 11 时表示偏移。
    static func readName(_ data: Data, _ offset: inout Int) -> String? {
        var labels: [String] = []
        var jumped = false
        var cursor = offset
        var guardCount = 0

        while cursor < data.count {
            guardCount += 1
            if guardCount > 128 { return nil }   // 防环

            let len = data[cursor]
            if len == 0 {
                cursor += 1
                if !jumped { offset = cursor }
                return labels.isEmpty ? "" : labels.joined(separator: ".")
            }
            if len & 0xC0 == 0xC0 {
                guard cursor + 1 < data.count else { return nil }
                let ptr = (Int(len & 0x3F) << 8) | Int(data[cursor + 1])
                if !jumped {
                    offset = cursor + 2
                    jumped = true
                }
                cursor = ptr
                continue
            }
            let n = Int(len)
            guard cursor + 1 + n <= data.count else { return nil }
            let label = String(decoding: data[(cursor + 1)..<(cursor + 1 + n)], as: UTF8.self)
            labels.append(label)
            cursor += 1 + n
        }
        return nil
    }

    static func be16(_ data: Data, _ i: Int) -> UInt16 {
        guard i + 1 < data.count else { return 0 }
        return (UInt16(data[i]) << 8) | UInt16(data[i + 1])
    }

    static func be32(_ data: Data, _ i: Int) -> UInt32 {
        guard i + 3 < data.count else { return 0 }
        return (UInt32(data[i]) << 24) | (UInt32(data[i+1]) << 16)
             | (UInt32(data[i+2]) << 8) | UInt32(data[i+3])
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
        guard query.count >= 12 else { return nil }
        var out = Data(query)
        out[2] = 0x81  // QR=1, RD=1
        out[3] = 0x80  // RA=1, rcode=0
        out[6] = 0; out[7] = 0  // ANCOUNT
        out[8] = 0; out[9] = 0  // NSCOUNT
        out[10] = 0; out[11] = 0 // ARCOUNT
        return out
    }
}
