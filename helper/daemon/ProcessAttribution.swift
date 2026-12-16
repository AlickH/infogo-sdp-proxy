import Foundation
import Darwin
#if !HELPER_ATTRIBUTION_STANDALONE_TEST
import FlameShared
#endif

/// 传输层协议标识，避免 TCP 与 UDP 复用相同本机源端口时互相覆盖。
public enum PortAttributionProto: UInt8, Sendable {
    case any = 0
    case tcp = 6
    case udp = 17

    public init(queryValue: String?) {
        switch queryValue?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "tcp", "6": self = .tcp
        case "udp", "17", "quic": self = .udp
        default: self = .any
        }
    }

    public var label: String {
        switch self {
        case .tcp: return "tcp"
        case .udp: return "udp"
        case .any: return "any"
        }
    }
}

/// 端口 → 进程归属表（TCP/UDP 分表隔离、每表 8192 槽位、900 秒 TTL、最旧 `lastSeen` 淘汰），
/// 与 `/mapping` 和 `/mapping?port=&proto=` JSON 格式完全兼容。
public final class PortAttributionTable: @unchecked Sendable {
    public static let maxEntries = 8192
    public static let historySeconds: Int64 = 900

    public struct Entry: Equatable, Sendable {
        public var port: Int
        public var dstPort: Int
        public var proto: PortAttributionProto
        public var pid: Int
        public var lastSeen: Int64
        public var lastSeenMs: Int64
        /// 该 PID 首次占用此端口的时间。被周期扫描刷新时保持不变，换 PID 时重置。
        /// 界面据此判断条目活动窗口 [firstSeen, lastSeen] 是否与请求时间窗重叠。
        public var firstSeen: Int64
        public var firstSeenMs: Int64
        public var name: String
        public var path: String

        public init(port: Int, pid: Int, lastSeen: Int64, name: String, path: String,
                    dstPort: Int = 0, proto: PortAttributionProto = .tcp, lastSeenMs: Int64? = nil,
                    firstSeen: Int64? = nil, firstSeenMs: Int64? = nil) {
            self.port = port
            self.dstPort = dstPort
            self.proto = proto
            self.pid = pid
            self.lastSeen = lastSeen
            self.lastSeenMs = lastSeenMs ?? (lastSeen * 1000)
            self.firstSeen = firstSeen ?? lastSeen
            self.firstSeenMs = firstSeenMs ?? self.lastSeenMs
            self.name = name
            self.path = path
        }
    }

    private struct ProtoBucket {
        var entries: [Entry] = []
        var portIndex: [Int] = Array(repeating: -1, count: 65536)

        init() {
            entries.reserveCapacity(PortAttributionTable.maxEntries)
        }

        mutating func upsert(proto: PortAttributionProto, port: Int, dstPort: Int,
                             pid: Int, name: String, path: String, now: Int64, nowMs: Int64) {
            var slot = portIndex[port]
            if slot < 0 {
                if entries.count < PortAttributionTable.maxEntries {
                    slot = entries.count
                    entries.append(Entry(port: port, pid: pid, lastSeen: now, name: name, path: path,
                                         dstPort: dstPort, proto: proto, lastSeenMs: nowMs))
                } else {
                    var oldestIdx = 0
                    var oldestTs = entries[0].lastSeenMs
                    slot = -1
                    for i in 0..<entries.count {
                        if now - entries[i].lastSeen > PortAttributionTable.historySeconds {
                            slot = i
                            break
                        }
                        if entries[i].lastSeenMs < oldestTs {
                            oldestTs = entries[i].lastSeenMs
                            oldestIdx = i
                        }
                    }
                    if slot < 0 { slot = oldestIdx }
                    let oldPort = entries[slot].port
                    if oldPort > 0 && oldPort < 65536 && portIndex[oldPort] == slot {
                        portIndex[oldPort] = -1
                    }
                    entries[slot] = Entry(port: port, pid: pid, lastSeen: now, name: name, path: path,
                                          dstPort: dstPort, proto: proto, lastSeenMs: nowMs)
                }
                portIndex[port] = slot
            } else {
                // 不允许无 PID 的虚拟 NAT 条目覆盖 2 秒内刚记录的真实宿主机进程
                if pid == 0 && entries[slot].pid > 0 && nowMs - entries[slot].lastSeenMs <= 2000 {
                    return
                }
                let samePID = (entries[slot].pid == pid)
                if !samePID {
                    entries[slot].firstSeen = now
                    entries[slot].firstSeenMs = nowMs
                }
                entries[slot].pid = pid
                entries[slot].lastSeen = now
                entries[slot].lastSeenMs = nowMs
                if dstPort > 0 {
                    entries[slot].dstPort = dstPort
                }
                // 进程刚退出时 proc_pidpath 可能拿不到路径，同 PID 保留此前已解析的 path 与名称
                if samePID && path.isEmpty && !entries[slot].path.isEmpty {
                    if entries[slot].name.isEmpty {
                        entries[slot].name = name
                    }
                } else {
                    entries[slot].name = name
                    entries[slot].path = path
                }
            }
        }

        func lookup(port: Int, now: Int64) -> Entry? {
            let slot = portIndex[port]
            guard slot >= 0 else { return nil }
            let e = entries[slot]
            guard now - e.lastSeen <= PortAttributionTable.historySeconds else { return nil }
            return e
        }

        func needsScan(port: Int, nowMs: Int64, freshMs: Int64) -> Bool {
            let slot = portIndex[port]
            if slot < 0 { return true }
            return nowMs - entries[slot].lastSeenMs > freshMs
        }
    }

    private let lock = NSLock()
    private var tcpBucket = ProtoBucket()
    private var udpBucket = ProtoBucket()

    public init() {}

    public var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return tcpBucket.entries.count + udpBucket.entries.count
    }

    /// 兼容旧签名的写入接口（默认写入 TCP 桶）。
    public func upsert(port: Int, pid: Int, name: String, path: String, now: Int64) {
        upsert(proto: .tcp, port: port, dstPort: 0, pid: pid, name: name, path: path, now: now)
    }

    /// 按协议分表写入端口归属记录（毫秒级时间戳，支持同端口新连接即时覆盖旧进程）。
    public func upsert(proto: PortAttributionProto, port: Int, dstPort: Int = 0,
                       pid: Int, name: String, path: String, now: Int64, nowMs: Int64? = nil) {
        guard port > 0 && port < 65536 else { return }
        let tsMs = nowMs ?? Self.currentTimeMs(fallbackSec: now)
        lock.lock()
        defer { lock.unlock() }
        switch proto {
        case .udp:
            udpBucket.upsert(proto: .udp, port: port, dstPort: dstPort, pid: pid, name: name, path: path, now: now, nowMs: tsMs)
        case .tcp, .any:
            tcpBucket.upsert(proto: .tcp, port: port, dstPort: dstPort, pid: pid, name: name, path: path, now: now, nowMs: tsMs)
        }
    }

    public func needsScan(forPort port: Int, now: Int64) -> Bool {
        needsScan(proto: .any, forPort: port, now: now)
    }

    public func needsScan(proto: PortAttributionProto, forPort port: Int, now: Int64,
                          freshMs: Int64 = 1200) -> Bool {
        guard port > 0 && port < 65536 else { return false }
        let nowMs = Self.currentTimeMs(fallbackSec: now)
        lock.lock()
        defer { lock.unlock() }
        switch proto {
        case .tcp:
            return tcpBucket.needsScan(port: port, nowMs: nowMs, freshMs: freshMs)
        case .udp:
            return udpBucket.needsScan(port: port, nowMs: nowMs, freshMs: freshMs)
        case .any:
            return tcpBucket.needsScan(port: port, nowMs: nowMs, freshMs: freshMs)
                && udpBucket.needsScan(port: port, nowMs: nowMs, freshMs: freshMs)
        }
    }

    public func lookup(port: Int, proto: PortAttributionProto = .any, now: Int64) -> Entry? {
        guard port > 0 && port < 65536 else { return nil }
        lock.lock()
        defer { lock.unlock() }
        switch proto {
        case .tcp:
            return tcpBucket.lookup(port: port, now: now)
        case .udp:
            return udpBucket.lookup(port: port, now: now)
        case .any:
            let t = tcpBucket.lookup(port: port, now: now)
            let u = udpBucket.lookup(port: port, now: now)
            switch (t, u) {
            case let (te?, ue?):
                return te.lastSeenMs >= ue.lastSeenMs ? te : ue
            case let (te?, nil):
                return te
            case let (nil, ue?):
                return ue
            case (nil, nil):
                return nil
            }
        }
    }

    /// 单端口查询：支持按协议精确查询；端口不存在或过期返回 `{}`。
    public func portJSON(port: Int, proto: PortAttributionProto = .any, now: Int64) -> Data {
        guard let entry = lookup(port: port, proto: proto, now: now) else {
            return Data("{}".utf8)
        }
        var out = Data()
        out.append(contentsOf: "{\"updatedAt\":\(now),\"port\":\(entry.port),\"proto\":\"\(entry.proto.label)\",\"dstPort\":\(entry.dstPort),\"pid\":\(entry.pid),\"firstSeen\":\(entry.firstSeen),\"lastSeen\":\(entry.lastSeen),\"name\":\"".utf8)
        Self.appendJSONEscaped(entry.name, to: &out)
        out.append(contentsOf: "\",\"path\":\"".utf8)
        Self.appendJSONEscaped(entry.path, to: &out)
        out.append(contentsOf: "\"}".utf8)
        return out
    }

    public func buildJSON(now: Int64) -> Data {
        lock.lock()
        let tcpSnap = tcpBucket.entries
        let udpSnap = udpBucket.entries
        lock.unlock()

        // 兼容旧全表接口：同端口保留最新 lastSeenMs 的条目
        var merged: [Int: Entry] = [:]
        merged.reserveCapacity(tcpSnap.count + udpSnap.count)
        var tcpLive: [Entry] = []
        tcpLive.reserveCapacity(tcpSnap.count)
        for e in tcpSnap where now - e.lastSeen <= Self.historySeconds {
            merged[e.port] = e
            tcpLive.append(e)
        }
        var udpLive: [Entry] = []
        udpLive.reserveCapacity(udpSnap.count)
        for e in udpSnap where now - e.lastSeen <= Self.historySeconds {
            udpLive.append(e)
            if let existing = merged[e.port], existing.lastSeenMs > e.lastSeenMs { continue }
            merged[e.port] = e
        }

        var out = Data()
        out.reserveCapacity(min(4 * 1024 * 1024, max(256, (merged.count + tcpLive.count + udpLive.count) * 128)))
        out.append(contentsOf: "{\"updatedAt\":\(now),\"ports\":{".utf8)
        Self.appendPortMap(merged.values, to: &out)
        out.append(contentsOf: "},\"tcp\":{".utf8)
        Self.appendPortMap(tcpLive, to: &out)
        out.append(contentsOf: "},\"udp\":{".utf8)
        Self.appendPortMap(udpLive, to: &out)
        out.append(contentsOf: "}}".utf8)
        return out
    }

    private static func appendPortMap<S: Sequence>(_ entries: S, to out: inout Data) where S.Element == Entry {
        var first = true
        for entry in entries {
            if !first { out.append(0x2C) } // ','
            first = false
            out.append(contentsOf: "\"\(entry.port)\":{\"pid\":\(entry.pid),\"proto\":\"\(entry.proto.label)\",\"firstSeen\":\(entry.firstSeen),\"lastSeen\":\(entry.lastSeen),\"name\":\"".utf8)
            Self.appendJSONEscaped(entry.name, to: &out)
            out.append(contentsOf: "\",\"path\":\"".utf8)
            Self.appendJSONEscaped(entry.path, to: &out)
            out.append(contentsOf: "\"}".utf8)
        }
    }

    private static func currentTimeMs(fallbackSec: Int64) -> Int64 {
        var tv = timeval()
        if gettimeofday(&tv, nil) == 0 {
            let realSec = Int64(tv.tv_sec)
            // 单元测试可能传入自定义逻辑时间戳（如 now = 1000），与真实时钟差超过 60s 时以传入值为准
            if abs(realSec - fallbackSec) <= 60 {
                return realSec * 1000 + Int64(tv.tv_usec / 1000)
            }
        }
        return fallbackSec * 1000
    }

    private static func appendJSONEscaped(_ string: String, to out: inout Data) {
        for byte in string.utf8 {
            switch byte {
            case 0x22: out.append(contentsOf: [0x5C, 0x22]) // \"
            case 0x5C: out.append(contentsOf: [0x5C, 0x5C]) // \\
            case 0x08: out.append(contentsOf: [0x5C, 0x62]) // \b
            case 0x0C: out.append(contentsOf: [0x5C, 0x66]) // \f
            case 0x0A: out.append(contentsOf: [0x5C, 0x6E]) // \n
            case 0x0D: out.append(contentsOf: [0x5C, 0x72]) // \r
            case 0x09: out.append(contentsOf: [0x5C, 0x74]) // \t
            default:
                if byte < 0x20 {
                    let hex = String(format: "\\u%04x", byte)
                    out.append(contentsOf: hex.utf8)
                } else {
                    out.append(byte)
                }
            }
        }
    }
}

public enum NetstatParser {
    public struct ParsedLine: Equatable, Sendable {
        public let port: Int
        public let pid: Int
        public let name: String
        public let proto: PortAttributionProto

        public init(port: Int, pid: Int, name: String, proto: PortAttributionProto = .tcp) {
            self.port = port
            self.pid = pid
            self.name = name
            self.proto = proto
        }
    }

    @inline(__always)
    private static func isSpace(_ b: UInt8) -> Bool {
        b == 0x20 || b == 0x09 || b == 0x0D || b == 0x0A
    }

    /// 解析 `netstat -anv -p tcp|udp` 单行，覆盖 Skywalk 与 BSD socket。
    ///
    /// 不再硬编码行尾固定跳过 8 列：在跳过前缀协议与地址列后，动态识别 `<process_name>:<pid>`
    /// 令牌（支持进程名含空格，如 `Google Chrome Helper:1234`，并免疫不同 macOS 版本的尾部统计列增减）。
    public static func parseLine(_ line: String) -> ParsedLine? {
        let bytes = Array(line.utf8)
        let n = bytes.count
        var p = 0
        while p < n && isSpace(bytes[p]) { p += 1 }
        guard p + 4 <= n else { return nil }

        let proto: PortAttributionProto
        if bytes[p] == 0x74 && bytes[p + 1] == 0x63 && bytes[p + 2] == 0x70 &&
            (bytes[p + 3] == 0x34 || bytes[p + 3] == 0x36) {
            proto = .tcp
        } else if bytes[p] == 0x75 && bytes[p + 1] == 0x64 && bytes[p + 2] == 0x70 &&
            (bytes[p + 3] == 0x34 || bytes[p + 3] == 0x36) {
            proto = .udp
        } else {
            return nil
        }

        // 前置列：tcp4/6 为 Proto Recv-Q Send-Q Local Foreign (state) rhiwat shiwat [pid...]；
        // udp4/6 无 (state) 列，直接到 shiwat。这里只需精确定位第 4 列 Local Address 和其后的搜索起点。
        var localStart = -1
        var localEnd = -1
        var colIdx = 0
        let minSkipCols = (proto == .tcp) ? 8 : 7
        var searchStart = -1

        while p < n {
            while p < n && isSpace(bytes[p]) { p += 1 }
            if p >= n { break }
            let tokStart = p
            while p < n && !isSpace(bytes[p]) { p += 1 }
            let tokEnd = p
            if colIdx == 3 {
                localStart = tokStart
                localEnd = tokEnd
            }
            colIdx += 1
            if colIdx == minSkipCols {
                searchStart = tokEnd
                break
            }
        }
        guard localStart >= 0, searchStart >= 0 else { return nil }

        // Local Address 末段 '.' 后即端口
        var lastDot = -1
        var q = localEnd
        while q > localStart {
            if bytes[q - 1] == 0x2E { // '.'
                lastDot = q - 1
                break
            }
            q -= 1
        }
        guard lastDot >= 0, lastDot + 1 < localEnd else { return nil }
        if bytes[lastDot + 1] == 0x2A { return nil } // '*'

        var port = 0
        for idx in (lastDot + 1)..<localEnd {
            let c = bytes[idx]
            guard c >= 0x30 && c <= 0x39 else { return nil }
            port = port * 10 + Int(c - 0x30)
            if port >= 65536 { return nil }
        }
        guard port > 0 else { return nil }

        // 动态定位 `<proc_name>:<pid>`：支持进程名含空格，跳过纯数字统计列。
        // 规则：从 searchStart 向后找第一个形如 `<non-empty>:<positive-int>` 的结尾位置；
        // 遇到 `:` 且右侧紧跟纯数字（1..pid_t.max）并到达空白/行尾时，向左回溯到最近的数字列边界。
        let maxPID = Int(pid_t.max)
        var scan = searchStart
        var tokenStartAfterNumeric = searchStart
        while scan < n {
            while scan < n && isSpace(bytes[scan]) { scan += 1 }
            if scan >= n { break }
            let tokStart = scan
            var lastColon = -1
            var allDigits = true
            while scan < n && !isSpace(bytes[scan]) {
                let b = bytes[scan]
                if b == 0x3A { lastColon = scan }
                if b < 0x30 || b > 0x39 { allDigits = false }
                scan += 1
            }
            let tokEnd = scan
            if allDigits {
                // 记录最近一个纯数字列（如 rhiwat/shiwat）的结束位置，进程名必定在其之后
                tokenStartAfterNumeric = tokEnd
                continue
            }
            if lastColon > tokStart && lastColon + 1 < tokEnd {
                var pid = 0
                var validPID = true
                for idx in (lastColon + 1)..<tokEnd {
                    let c = bytes[idx]
                    if c < 0x30 || c > 0x39 { validPID = false; break }
                    pid = pid * 10 + Int(c - 0x30)
                    if pid > maxPID { validPID = false; break }
                }
                if validPID && pid > 0 {
                    var nameStart = tokenStartAfterNumeric
                    while nameStart < lastColon && isSpace(bytes[nameStart]) { nameStart += 1 }
                    if nameStart < lastColon {
                        let name = String(decoding: bytes[nameStart..<lastColon], as: UTF8.self)
                        // 过滤像 `0x1234:56` 或 `fe80::1` 这类非进程名令牌
                        if !name.contains("::") {
                            return ParsedLine(port: port, pid: pid, name: name, proto: proto)
                        }
                    }
                }
            }
        }

        return nil
    }

    public static func isRelayName(_ name: String) -> Bool {
        name == "FlameNE" || name == "FlameHelper"
    }
}

/// 解析 macOS `pfctl -q -s state` 输出中的出站 NAT 映射行，用于将 Apple `vmnet.framework`
/// 经内核 `pf` NAT 改写后的源端口（如 `198.19.0.1:33858 (10.211.55.3:51234) -> ...`）
/// 反查回原始虚拟网桥内网 IP。
public enum PFNATStateParser {
    public struct ParsedNATState: Equatable, Sendable {
        public let proto: PortAttributionProto
        public let natIP: String
        public let natPort: Int
        public let origIP: String
        public let origPort: Int
        public let dstPort: Int

        public init(proto: PortAttributionProto, natIP: String, natPort: Int,
                    origIP: String, origPort: Int, dstPort: Int) {
            self.proto = proto
            self.natIP = natIP
            self.natPort = natPort
            self.origIP = origIP
            self.origPort = origPort
            self.dstPort = dstPort
        }
    }

    public static func parseLine(_ line: String) -> ParsedNATState? {
        guard line.contains("->") else { return nil }
        let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" || $0 == "\n" })
        guard tokens.count >= 6 else { return nil }
        let protoStr = tokens[1]
        let proto: PortAttributionProto
        if protoStr == "tcp" {
            proto = .tcp
        } else if protoStr == "udp" {
            proto = .udp
        } else {
            return nil
        }

        // 格式 1（macOS / FreeBSD / OpenBSD 4.5 pfctl 实际格式，双箭头）：
        // ALL tcp 10.211.55.3:51234 -> 198.19.0.1:33858 -> 192.168.64.6:7680 ESTABLISHED:ESTABLISHED
        if tokens.count >= 7, tokens[3] == "->", tokens[5] == "->" {
            guard let (origIP, origPort) = splitHostPort(tokens[2]),
                  let (natIP, natPort) = splitHostPort(tokens[4]),
                  let (_, dstPort) = splitHostPort(tokens[6]),
                  natPort > 0, natPort < 65536,
                  !origIP.isEmpty, origIP != natIP else {
                return nil
            }
            return ParsedNATState(
                proto: proto,
                natIP: natIP,
                natPort: natPort,
                origIP: origIP,
                origPort: origPort,
                dstPort: dstPort
            )
        }

        // 格式 2（OpenBSD 5+ 括号格式兼容）：
        // ALL tcp 198.19.0.1:33858 (10.211.55.3:51234) -> 192.168.64.6:7680 ESTABLISHED:ESTABLISHED
        if tokens[4] == "->" {
            let origToken = tokens[3]
            guard origToken.hasPrefix("("), origToken.hasSuffix(")"), origToken.count > 2 else { return nil }
            let origInner = origToken.dropFirst().dropLast()
            guard let (natIP, natPort) = splitHostPort(tokens[2]),
                  let (origIP, origPort) = splitHostPort(origInner),
                  let (_, dstPort) = splitHostPort(tokens[5]),
                  natPort > 0, natPort < 65536,
                  !origIP.isEmpty, origIP != natIP else {
                return nil
            }
            return ParsedNATState(
                proto: proto,
                natIP: natIP,
                natPort: natPort,
                origIP: origIP,
                origPort: origPort,
                dstPort: dstPort
            )
        }
        return nil
    }

    private static func splitHostPort(_ s: Substring) -> (String, Int)? {
        guard let colon = s.lastIndex(of: ":") else { return nil }
        let hostPart = s[..<colon]
        let portPart = s[s.index(after: colon)...]
        guard let port = Int(portPart), port >= 0, port < 65536 else { return nil }
        var host = String(hostPart)
        if host.hasPrefix("["), host.hasSuffix("]"), host.count > 2 {
            host = String(host.dropFirst().dropLast())
        }
        guard !host.isEmpty else { return nil }
        return (host, port)
    }
}

/// Helper 侧动态虚拟网桥探测（`bridge*` / `vnic*` / `vmnet*`，5 秒缓存，不硬编码网段）。
public enum HelperVirtualBridgeDetector {
    public struct Subnet: Equatable, Sendable {
        public let interface: String
        public let hostIPv4: UInt32
        public let netmask: UInt32
    }

    private final class Cache: @unchecked Sendable {
        let lock = NSLock()
        var subnets: [Subnet] = []
        var lastRefresh: TimeInterval = 0
    }

    private static let cache = Cache()
    private static let cacheTTL: TimeInterval = 5

    public static func currentSubnets() -> [Subnet] {
        let now = Date().timeIntervalSince1970
        cache.lock.lock()
        if now - cache.lastRefresh < cacheTTL {
            let snap = cache.subnets
            cache.lock.unlock()
            return snap
        }
        cache.lock.unlock()

        let fresh = scanInterfaces()
        cache.lock.lock()
        cache.subnets = fresh
        cache.lastRefresh = now
        cache.lock.unlock()
        return fresh
    }

    public static func hasVirtualBridges() -> Bool {
        !currentSubnets().isEmpty
    }

    public static func matchesVirtualSubnet(ip: String) -> Bool {
        guard let ipVal = parseIPv4(ip) else { return false }
        let subnets = currentSubnets()
        guard !subnets.isEmpty else { return false }
        for s in subnets where ipVal == s.hostIPv4 {
            return false
        }
        for s in subnets {
            if (ipVal & s.netmask) == (s.hostIPv4 & s.netmask) {
                return true
            }
        }
        return false
    }

    private static func parseIPv4(_ s: String) -> UInt32? {
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard let b = UInt32(p), b <= 255 else { return nil }
            v = (v << 8) | b
        }
        return v
    }

    private static func scanInterfaces() -> [Subnet] {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(first) }

        var results: [Subnet] = []
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            defer { ptr = cur.pointee.ifa_next }
            guard let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  let maskSA = cur.pointee.ifa_netmask, maskSA.pointee.sa_family == UInt8(AF_INET) else {
                continue
            }
            let flags = Int32(cur.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
            let name = String(cString: cur.pointee.ifa_name)
            guard name.hasPrefix("bridge") || name.hasPrefix("vnic") || name.hasPrefix("vmnet") else { continue }

            let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let msin = maskSA.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let hostIPv4 = UInt32(bigEndian: sin.sin_addr.s_addr)
            let netmask = UInt32(bigEndian: msin.sin_addr.s_addr)
            guard netmask != 0, netmask != 0xFFFF_FFFF, (hostIPv4 >> 16) != 0xA9FE else { continue }

            results.append(Subnet(interface: name, hostIPv4: hostIPv4, netmask: netmask))
        }
        return results
    }
}

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
final class ProcessAttributionService: @unchecked Sendable {
    let table = PortAttributionTable()

    private let queue = DispatchQueue(label: "com.alick.flame.helper.attribution", qos: .utility)
    private let pktapQueue = DispatchQueue(label: "com.alick.flame.helper.attribution.pktap", qos: .userInteractive)
    private let fallbackQueue = DispatchQueue(label: "com.alick.flame.helper.attribution.fallback", qos: .userInitiated)
    private let scanQueue = DispatchQueue(label: "com.alick.flame.helper.attribution.scan", qos: .userInitiated, attributes: .concurrent)

    private var scanTimer: DispatchSourceTimer?
    private var rescanTimer: DispatchSourceTimer?
    private var pushFD: Int32 = -1
    private var pushSource: DispatchSourceRead?
    // 节流时间戳统一由 scanThrottleLock 保护：portJSON 在 HTTP 线程同步查询，
    // 不得借道 fallbackQueue.sync——队列后排着 pfctl/netstat 任务时会排队耗尽 NE 的 150ms 超时窗口。
    private let scanThrottleLock = NSLock()
    private var lastNetstatScanNs: UInt64 = 0
    private var lastLibprocScanNs: UInt64 = 0
    private var lastPFScanNs: UInt64 = 0
    private var pendingRescan = false

    // Kernel PKTAP real-time stream state
    private let pktapStateLock = NSLock()
    private var pktapHandle: UnsafeMutableRawPointer?
    private var pktapSource: DispatchSourceRead?
    private var _pktapActive = false
    private var _pktapInterface = ""
    private var _pktapEvents: UInt64 = 0
    private var _pktapLoggedNonLoopback = false

    // Short-TTL PID → ResolvedProcInfo cache (shared across pktap & scans)
    private let pidCacheLock = NSLock()
    private var pidCache: [pid_t: (info: ResolvedProcInfo?, expiresAt: Int64)] = [:]

    var isPktapActive: Bool {
        pktapStateLock.lock(); defer { pktapStateLock.unlock() }
        return _pktapActive
    }

    var pktapInterfaceName: String {
        pktapStateLock.lock(); defer { pktapStateLock.unlock() }
        return _pktapInterface
    }

    var pktapEventCount: UInt64 {
        pktapStateLock.lock(); defer { pktapStateLock.unlock() }
        return _pktapEvents
    }

    func start() {
        queue.async { [weak self] in
            guard let self else { return }
            let now = Int64(time(nil))
            self.startPktapMonitor()
            // 启动时做一次初始扫描，覆盖在 Helper 启动前已存在的长连接
            self.scanLibproc(now: now)
            if !self.isPktapActive {
                self.scanNetstat(now: now)
            }
            self.startPeriodicTimer()
            self.startPushListener()
        }
    }

    func stop() {
        pktapQueue.sync {
            let src = pktapSource
            pktapSource = nil
            src?.cancel()
            if src == nil, let h = pktapHandle {
                pktapHandle = nil
                flame_pktap_close(h)
            }
            pktapStateLock.lock()
            _pktapActive = false
            pktapStateLock.unlock()
        }
        queue.sync {
            scanTimer?.cancel()
            scanTimer = nil
            rescanTimer?.cancel()
            rescanTimer = nil
            let src = pushSource
            pushSource = nil
            pushFD = -1
            src?.cancel()
        }
    }

    func mappingJSON() -> Data {
        table.buildJSON(now: Int64(time(nil)))
    }

    func portJSON(port: Int, proto: PortAttributionProto = .any) -> Data {
        let now = Int64(time(nil))
        if let _ = table.lookup(port: port, proto: proto, now: now) {
            return table.portJSON(port: port, proto: proto, now: now)
        }
        // 冷端口按需快查：先尝试极速 libproc（带 15ms 节流，零 fork/exec）
        if claimLibprocScan(nowNs: DispatchTime.now().uptimeNanoseconds) {
            scanLibproc(now: now)
            if let _ = table.lookup(port: port, proto: proto, now: now) {
                return table.portJSON(port: port, proto: proto, now: now)
            }
        }
        // 本机进程未命中且存在虚拟网桥（bridge*/vnic*/vmnet*）：反查一次内核 pf NAT 状态表（120ms 节流）
        if HelperVirtualBridgeDetector.hasVirtualBridges(),
           claimPFScan(nowNs: DispatchTime.now().uptimeNanoseconds, intervalNs: 120_000_000) {
            scanPFNATStates(now: now)
        }
        return table.portJSON(port: port, proto: proto, now: now)
    }

    private func claimLibprocScan(nowNs: UInt64) -> Bool {
        scanThrottleLock.lock()
        defer { scanThrottleLock.unlock() }
        guard nowNs &- lastLibprocScanNs >= 15_000_000 else { return false }
        lastLibprocScanNs = nowNs
        return true
    }

    private func claimPFScan(nowNs: UInt64, intervalNs: UInt64) -> Bool {
        scanThrottleLock.lock()
        defer { scanThrottleLock.unlock() }
        guard nowNs &- lastPFScanNs >= intervalNs else { return false }
        lastPFScanNs = nowNs
        return true
    }

    private func claimNetstatScan(nowNs: UInt64, intervalNs: UInt64) -> Bool {
        scanThrottleLock.lock()
        defer { scanThrottleLock.unlock() }
        guard nowNs &- lastNetstatScanNs >= intervalNs else { return false }
        lastNetstatScanNs = nowNs
        return true
    }

    private func markNetstatScan(nowNs: UInt64) {
        scanThrottleLock.lock()
        lastNetstatScanNs = nowNs
        scanThrottleLock.unlock()
    }

    // MARK: - Kernel PKTAP real-time monitor

    private func startPktapMonitor() {
        var ifaceBuf = [CChar](repeating: 0, count: 64)
        var errBuf = [CChar](repeating: 0, count: 256)
        guard let handle = flame_pktap_open(&ifaceBuf, ifaceBuf.count, &errBuf, errBuf.count) else {
            let errText = String(cString: errBuf)
            HelperLog.log(.warning, "proc", "pktap 初始化失败，回退 libproc+netstat 模式：\(errText)")
            return
        }
        let fd = flame_pktap_fd(handle)
        guard fd >= 0 else {
            flame_pktap_close(handle)
            HelperLog.log(.warning, "proc", "pktap fd 无效，回退 libproc+netstat 模式")
            return
        }
        let ifaceName = String(cString: ifaceBuf)
        let warnText = String(cString: errBuf)

        pktapQueue.sync {
            pktapHandle = handle
            let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: pktapQueue)
            src.setEventHandler { [weak self] in
                self?.drainPktapEvents()
            }
            src.setCancelHandler { [weak self] in
                if let h = self?.pktapHandle {
                    self?.pktapHandle = nil
                    flame_pktap_close(h)
                }
            }
            pktapSource = src
            pktapStateLock.lock()
            _pktapActive = true
            _pktapInterface = ifaceName
            pktapStateLock.unlock()
            src.resume()
        }

        if warnText.isEmpty {
            HelperLog.log(.notice, "proc", "内核 pktap 归属监听已启动（iface=\(ifaceName), BPF 过滤 TCP SYN + UDP）")
        } else {
            HelperLog.log(.warning, "proc", "内核 pktap 归属监听已启动（iface=\(ifaceName), \(warnText)）")
        }
    }

    /// 隧道重建或系统唤醒后刷新 `pktap` 句柄（`iptap` 挂在内核 IP 层与 `utun` 编号解耦，无需重建以免产生盲区）。
    func restartPktapMonitor(reason: String) {
        pktapStateLock.lock()
        let activeIface = _pktapInterface
        let active = _pktapActive
        pktapStateLock.unlock()
        if active && activeIface == "iptap" {
            return
        }
        queue.async { [weak self] in
            guard let self else { return }
            self.pktapQueue.sync {
                if let h = self.pktapHandle {
                    var recv: UInt32 = 0
                    var drop: UInt32 = 0
                    if flame_pktap_stats(h, &recv, &drop) {
                        HelperLog.log(.info, "proc", "刷新 pktap 监听（reason=\(reason), prev recv=\(recv) drop=\(drop)）")
                    }
                }
                let src = self.pktapSource
                self.pktapSource = nil
                src?.cancel()
                if src == nil, let h = self.pktapHandle {
                    self.pktapHandle = nil
                    flame_pktap_close(h)
                }
                self.pktapStateLock.lock()
                self._pktapActive = false
                self._pktapEvents = 0
                self._pktapLoggedNonLoopback = false
                self.pktapStateLock.unlock()
            }
            self.startPktapMonitor()
        }
    }

    private func drainPktapEvents() {
        guard let handle = pktapHandle else { return }
        let batchCap = 128
        var events = [flame_pktap_event_t](repeating: flame_pktap_event_t(), count: batchCap)
        let selfPID = getpid()
        let now = Int64(time(nil))

        // 持续排空直到内核 BPF 缓冲返回 rawPackets == 0（最多 32 批防止极端死循环）
        for _ in 0..<32 {
            var rawPackets: Int32 = 0
            let n = Int(flame_pktap_read_events(handle, &events, Int32(batchCap), &rawPackets))
            if n < 0 { break }
            if n == 0 {
                if rawPackets < Int32(batchCap) { break }
                continue
            }

            pktapStateLock.lock()
            let wasZero = (_pktapEvents == 0)
            _pktapEvents &+= UInt64(n)
            pktapStateLock.unlock()

            if wasZero, n > 0 {
                let first = events[0]
                let ifName = Self.cStringFromTuple(first.ifname)
                let commStr = Self.cStringFromTuple(first.comm)
                let protoStr = first.proto == UInt8(IPPROTO_UDP) ? "udp" : "tcp"
                HelperLog.log(.info, "proc", "pktap 首个事件已捕获：if=\(ifName) proto=\(protoStr) src=\(first.src_port) dst=\(first.dst_port) pid=\(first.pid) epid=\(first.epid) comm=\(commStr)")
            }

            for i in 0..<n {
                let ev = events[i]
                let port = Int(ev.src_port)
                guard port > 0, port < 65536 else { continue }
                let proto: PortAttributionProto = (ev.proto == UInt8(IPPROTO_UDP)) ? .udp : .tcp
                // 如果未装上内核 BPF（仅回退场景），TCP 只记录 SYN 或表里尚未命中的连接
                if proto == .tcp && ev.is_syn == 0 && !table.needsScan(proto: .tcp, forPort: port, now: now, freshMs: 5000) {
                    continue
                }
                let rawPID = ev.pid
                let effPID = ev.epid
                guard rawPID > 1, rawPID != selfPID else { continue }

                let commStr = Self.cStringFromTuple(ev.comm)
                if NetstatParser.isRelayName(commStr) { continue }

                let ifName = Self.cStringFromTuple(ev.ifname)
                if ifName != "lo0" {
                    pktapStateLock.lock()
                    let shouldLog = !_pktapLoggedNonLoopback
                    if shouldLog { _pktapLoggedNonLoopback = true }
                    pktapStateLock.unlock()
                    if shouldLog {
                        let protoStr = proto == .udp ? "udp" : "tcp"
                        HelperLog.log(.info, "proc", "pktap 首个非回环事件已捕获：if=\(ifName) proto=\(protoStr) src=\(ev.src_port) dst=\(ev.dst_port) pid=\(rawPID) epid=\(effPID) comm=\(commStr)")
                    }
                }

                // UDP 同流高频包快速短路：若同端口同 PID 1 秒内已写过则直接刷新时间，零 proc_pidpath 开销
                let candidatePID = (effPID > 1 && effPID != selfPID) ? effPID : rawPID
                if proto == .udp,
                   let existing = table.lookup(port: port, proto: .udp, now: now),
                   (existing.pid == Int(candidatePID) || existing.pid == Int(rawPID)),
                   now - existing.lastSeen <= 1 {
                    continue
                }

                let ecommStr = Self.cStringFromTuple(ev.ecomm)
                guard let info = resolvePktapProcessInfo(
                    rawPID: rawPID,
                    effPID: effPID,
                    comm: commStr,
                    ecomm: ecommStr,
                    selfPID: selfPID,
                    now: now
                ) else {
                    continue
                }
                table.upsert(
                    proto: proto,
                    port: port,
                    dstPort: Int(ev.dst_port),
                    pid: info.pid,
                    name: info.name,
                    path: info.path,
                    now: now
                )
            }
            if rawPackets < Int32(batchCap) { break }
        }
    }

    private func resolvePktapProcessInfo(
        rawPID: pid_t,
        effPID: pid_t,
        comm: String,
        ecomm: String,
        selfPID: pid_t,
        now: Int64
    ) -> ResolvedProcInfo? {
        // 优先采用内核直接给出的 Effective PID（可把 Safari WebContent / XPC / nsurlsessiond 精确归因到宿主 App）
        if effPID > 1 && effPID != selfPID && effPID != rawPID {
            if let effInfo = resolveProcessInfoCached(pid: effPID, fallbackName: ecomm, now: now),
               effInfo.path.contains(".app/") {
                return effInfo
            }
        }
        return resolveProcessInfoCached(pid: rawPID, fallbackName: comm, now: now)
    }

    private static func cStringFromTuple<T>(_ tuple: T) -> String {
        withUnsafeBytes(of: tuple) { raw in
            let bytes = raw.prefix { $0 != 0 }
            return String(decoding: bytes, as: UTF8.self)
        }
    }

    // MARK: - Periodic sweep & UDP push fallback

    private func startPeriodicTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        // pktap 活跃时仅每 10 秒做一次轻量 libproc 巡检（零 netstat 子进程）；
        // 非 pktap 降级模式维持每 2 秒扫描。
        let interval: Double = isPktapActive ? 10.0 : 2.0
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(250))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            let now = Int64(time(nil))
            self.scanLibproc(now: now)
            if HelperVirtualBridgeDetector.hasVirtualBridges() {
                self.fallbackQueue.async { [weak self] in
                    self?.scanPFNATStates(now: now)
                }
            }
            if !self.isPktapActive {
                self.fallbackQueue.async { [weak self] in
                    self?.scanNetstat(now: now)
                }
            }
        }
        timer.resume()
        scanTimer = timer
    }

    private func startPushListener() {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = FlameHelperConstants.pushPort.bigEndian
        addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian

        let bindOK = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if bindOK < 0 {
            HelperLog.log(.error, "proc", "udp bind \(FlameHelperConstants.pushPort) failed errno=\(errno)")
            close(fd)
            return
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        pushFD = fd

        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        src.setEventHandler { [weak self] in
            self?.drainPushDatagrams()
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        src.resume()
        pushSource = src
    }

    private func drainPushDatagrams() {
        guard pushFD >= 0 else { return }
        let now = Int64(time(nil))
        var missing: [(port: Int, proto: PortAttributionProto)] = []
        var buf = [UInt8](repeating: 0, count: 64)

        for _ in 0..<256 {
            let r = recv(pushFD, &buf, buf.count - 1, 0)
            if r <= 0 { break }
            buf[r] = 0
            guard let rawStr = String(bytes: buf[0..<r], encoding: .utf8) else { continue }
            let trimmed = rawStr.trimmingCharacters(in: .whitespacesAndNewlines)
            let parts = trimmed.split(separator: ":", maxSplits: 1)
            guard let first = parts.first, let port = Int(first), port > 0 && port < 65536 else {
                continue
            }
            let proto = parts.count > 1 ? PortAttributionProto(queryValue: String(parts[1])) : .any
            if table.needsScan(proto: proto, forPort: port, now: now) {
                missing.append((port, proto))
            }
        }

        guard !missing.isEmpty else { return }

        // 先走零 fork/exec 进程内 libproc 快路径（~5ms）
        scanLibproc(now: now)

        let stillMissing = missing.contains { table.needsScan(proto: $0.proto, forPort: $0.port, now: now) }
        guard stillMissing else { return }

        // 绝不在 push 串行 queue 上阻塞 wait netstat，避免后续端口排队超时
        let nowNs = DispatchTime.now().uptimeNanoseconds
        if HelperVirtualBridgeDetector.hasVirtualBridges() {
            fallbackQueue.async { [weak self] in
                guard let self else { return }
                if self.claimPFScan(nowNs: DispatchTime.now().uptimeNanoseconds, intervalNs: 200_000_000) {
                    self.scanPFNATStates(now: now)
                }
            }
        }
        if claimNetstatScan(nowNs: nowNs, intervalNs: 20_000_000) {
            pendingRescan = false
            fallbackQueue.async { [weak self] in
                self?.scanNetstat(now: now)
            }
        } else if !pendingRescan {
            pendingRescan = true
            scheduleDeferredRescan()
        }
    }

    private func scheduleDeferredRescan() {
        rescanTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(15))
        timer.setEventHandler { [weak self] in
            guard let self, self.pendingRescan else { return }
            self.pendingRescan = false
            self.markNetstatScan(nowNs: DispatchTime.now().uptimeNanoseconds)
            let now = Int64(time(nil))
            self.fallbackQueue.async { [weak self] in
                self?.scanNetstat(now: now)
            }
        }
        timer.resume()
        rescanTimer = timer
    }

    private func scanNetstat(now: Int64) {
        let group = DispatchGroup()
        group.enter()
        scanQueue.async { [weak self] in
            self?.scanNetstatProto("tcp", now: now)
            group.leave()
        }
        group.enter()
        scanQueue.async { [weak self] in
            self?.scanNetstatProto("udp", now: now)
            group.leave()
        }
        group.wait()
    }

    private struct ResolvedProcInfo {
        let pid: Int
        let name: String
        let path: String
    }

    private func resolveProcessInfoCached(pid rawPID: pid_t, fallbackName: String = "", now: Int64) -> ResolvedProcInfo? {
        pidCacheLock.lock()
        if let entry = pidCache[rawPID], entry.expiresAt > now {
            pidCacheLock.unlock()
            return entry.info
        }
        pidCacheLock.unlock()

        let resolved = resolveProcessInfo(pid: rawPID, fallbackName: fallbackName)
        pidCacheLock.lock()
        if pidCache.count > 512 {
            pidCache = pidCache.filter { $0.value.expiresAt > now }
        }
        pidCache[rawPID] = (resolved, now + 5)
        pidCacheLock.unlock()
        return resolved
    }

    private func resolveProcessInfo(pid rawPID: pid_t, fallbackName: String = "") -> ResolvedProcInfo? {
        var pid = rawPID
        var exe = procPath(for: pid)
        let effPID = resolveResponsibleAppPID(pid: pid, exe: exe)
        if effPID != pid {
            pid = effPID
            exe = procPath(for: pid)
        }

        var resolvedName: String
        if !exe.isEmpty {
            resolvedName = (exe as NSString).lastPathComponent
        } else if !fallbackName.isEmpty {
            resolvedName = fallbackName
        } else {
            resolvedName = procName(for: pid)
        }
        if Self.isScriptRuntime(resolvedName) {
            let script = procScriptName(for: pid)
            if !script.isEmpty {
                resolvedName = script
            }
        }

        if NetstatParser.isRelayName(resolvedName) { return nil }
        if resolvedName.isEmpty && exe.isEmpty { return nil }
        return ResolvedProcInfo(pid: Int(pid), name: resolvedName, path: exe)
    }

    private func scanLibproc(now: Int64) {
        let selfPID = getpid()
        let maxItems = 8192
        var items = [flame_port_pid_t](repeating: flame_port_pid_t(port: 0, dst_port: 0, proto: 0, pid: 0), count: maxItems)
        let count = Int(flame_scan_libproc_sockets(&items, Int32(maxItems), selfPID))
        guard count > 0 else { return }

        for i in 0..<count {
            let item = items[i]
            let port = Int(item.port)
            guard port > 0, port < 65536 else { continue }
            let rawPID = item.pid
            guard rawPID > 1, rawPID != selfPID else { continue }
            let proto: PortAttributionProto = (item.proto == UInt8(IPPROTO_UDP)) ? .udp : .tcp

            guard let info = resolveProcessInfoCached(pid: rawPID, now: now) else { continue }
            table.upsert(
                proto: proto,
                port: port,
                dstPort: Int(item.dst_port),
                pid: info.pid,
                name: info.name,
                path: info.path,
                now: now
            )
        }
    }

    private func resolveResponsibleAppPID(pid: pid_t, exe: String) -> pid_t {
        guard pid > 1, !exe.isEmpty else { return pid }
        if exe.contains(".app/") { return pid }
        // 放宽覆盖：除 .xpc/ 与系统框架外，也对 /Library/、/usr/libexec/、独立后台子进程尝试归因到宿主 App
        let rpid = flame_responsible_pid(pid)
        guard rpid > 1, rpid != pid else { return pid }

        let rpath = procPath(for: rpid)
        guard !rpath.isEmpty, rpath.contains(".app/") else { return pid }
        let rname = (rpath as NSString).lastPathComponent
        if NetstatParser.isRelayName(rname) { return pid }
        return rpid
    }

    private func procPath(for pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 4096)
        let n = flame_proc_pidpath(pid, &buf, buf.count)
        guard n > 0 else { return "" }
        return String(cString: buf)
    }

    private func procName(for pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 256)
        let n = flame_proc_name(pid, &buf, buf.count)
        guard n > 0 else { return "" }
        return String(cString: buf)
    }

    private static let scriptRuntimes: Set<String> = [
        "node", "python", "python3", "bun", "deno", "ruby", "perl", "tsx", "ts-node"
    ]

    private static func isScriptRuntime(_ name: String) -> Bool {
        let lower = name.lowercased()
        return scriptRuntimes.contains(lower) || lower.hasPrefix("python3.")
    }

    private func procScriptName(for pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 256)
        let n = flame_proc_script_name(pid, &buf, buf.count)
        guard n > 0 else { return "" }
        return String(cString: buf)
    }

    private func scanNetstatProto(_ proto: String, now: Int64) {
        let selfPID = getpid()
        var pipefd: [Int32] = [0, 0]
        guard pipe(&pipefd) == 0 else { return }
        _ = fcntl(pipefd[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(pipefd[1], F_SETFD, FD_CLOEXEC)

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO)
        posix_spawn_file_actions_addclose(&actions, pipefd[0])
        posix_spawn_file_actions_addclose(&actions, pipefd[1])

        let cArgs = ["/usr/sbin/netstat", "-anv", "-p", proto].map { strdup($0) }
        var argv: [UnsafeMutablePointer<CChar>?] = cArgs + [nil]
        defer {
            posix_spawn_file_actions_destroy(&actions)
            for ptr in cArgs { free(ptr) }
        }

        var child: pid_t = -1
        let rc = posix_spawn(&child, "/usr/sbin/netstat", &actions, nil, &argv, environ)
        close(pipefd[1])
        guard rc == 0, child > 0 else {
            close(pipefd[0])
            return
        }

        guard let fp = fdopen(pipefd[0], "r") else {
            close(pipefd[0])
            while waitpid(child, nil, 0) < 0 && errno == EINTR {}
            return
        }
        var lineBuf = [CChar](repeating: 0, count: 1024)
        while fgets(&lineBuf, Int32(lineBuf.count), fp) != nil {
            let line = String(cString: lineBuf)
            guard let parsed = NetstatParser.parseLine(line) else { continue }
            guard parsed.pid > 0, parsed.pid != Int(selfPID), !NetstatParser.isRelayName(parsed.name) else {
                continue
            }

            let rawPID = pid_t(parsed.pid)
            guard let info = resolveProcessInfoCached(pid: rawPID, fallbackName: parsed.name, now: now) else {
                continue
            }
            table.upsert(
                proto: parsed.proto,
                port: parsed.port,
                pid: info.pid,
                name: info.name,
                path: info.path,
                now: now
            )
        }
        fclose(fp)
        while waitpid(child, nil, 0) < 0 && errno == EINTR {}
    }

    /// 按需读取内核 `pf` NAT 状态表，将经 `vmnet` 共享网络 NAT 转发的虚拟机端口
    /// 归属为 `虚拟机 · <origIP>`（`path = "vm://<origIP>"`, `pid = 0`）。
    private func scanPFNATStates(now: Int64) {
        guard HelperVirtualBridgeDetector.hasVirtualBridges() else { return }
        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else { return }

        var actions: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addclose(&actions, pipeFDs[0])
        posix_spawn_file_actions_adddup2(&actions, pipeFDs[1], STDOUT_FILENO)
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addclose(&actions, pipeFDs[1])

        let argv: [UnsafeMutablePointer<CChar>?] = [
            strdup("/sbin/pfctl"),
            strdup("-q"),
            strdup("-s"),
            strdup("state"),
            nil
        ]
        defer { for p in argv { if let p { free(p) } } }

        var child: pid_t = 0
        let rc = posix_spawn(&child, "/sbin/pfctl", &actions, nil, argv, nil)
        close(pipeFDs[1])
        guard rc == 0 else {
            close(pipeFDs[0])
            return
        }
        guard let fp = fdopen(pipeFDs[0], "r") else {
            close(pipeFDs[0])
            while waitpid(child, nil, 0) < 0 && errno == EINTR {}
            return
        }

        var lineBuf = [CChar](repeating: 0, count: 512)
        while fgets(&lineBuf, Int32(lineBuf.count), fp) != nil {
            let line = String(cString: lineBuf)
            guard let parsed = PFNATStateParser.parseLine(line) else { continue }
            guard HelperVirtualBridgeDetector.matchesVirtualSubnet(ip: parsed.origIP) else { continue }
            table.upsert(
                proto: parsed.proto,
                port: parsed.natPort,
                dstPort: parsed.dstPort,
                pid: 0,
                name: "虚拟机 · \(parsed.origIP)",
                path: "vm://\(parsed.origIP)",
                now: now
            )
        }
        fclose(fp)
        while waitpid(child, nil, 0) < 0 && errno == EINTR {}
    }
}
#endif
