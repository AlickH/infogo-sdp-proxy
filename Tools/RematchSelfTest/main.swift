import Foundation
import Network
import Darwin

// rematch / REMATCH-NAME / sub-rules 的真实端到端自检。
//
// 驱动的是**生产代码路径**，不是照着语义另写一套判定：
//   - 配置解析：macapp/Core/ProfileYAML.swift + Profile.swift（含顶层 sub-rules）
//   - 规则表构建与匹配：ne/Merged/Rule/RuleEngine.swift（rematch 重匹配循环、
//     REMATCH-NAME、sub-rules 切换、环检测都在生产实现里）
//   - UDP 出口：ne/Merged/Net/LocalProxyServer.swift 的 SOCKS5 UDP ASSOCIATE
//     真实路径（Python UDP echo 作为目标）
//   - TCP 出口：ne/Merged/Net/DirectEgress.swift 的真实 NWConnection 直连
//     （与生产 LocalProxyServer 的 .direct 分支同一个拨号入口），Python TCP echo
//     作为目标；逐字节校验 32/1200/8192B 回显。
//
// 编译方式见 scripts/run-rematch-selftest.sh：本文件与上述生产文件一起编译，
// 下面「自检替身」段只补 NE 目标里不在编译范围内、且与 rematch 无关的类型。

// MARK: - 自检替身（只补齐本自检不链接的 NE 类型，签名与生产实现一致）

final class Tunnel {
    func send(_ data: Data) async throws {}
    func receive(max: Int) async throws -> Data? { nil }
    func cancel() {}
}

enum GatewayError: Error {
    case connect(String)
    case closed
}

enum PublicDNS {
    static func resolveIPv4(_ host: String) -> String? { nil }
    static func isIPv4(_ host: String) -> Bool { false }
}

final class StubDialer {
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.transport("自检替身没有拨号器")))
    }
    func udpTransport(host: String, port: UInt16, queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()
    func dialer(for policy: String) -> StubDialer? { nil }
}

/// `Shared/RuleSet.swift` 只用到 SharedStore 的容器路径和缓存元数据写盘；
/// 自检用临时目录替换，真实规则集/索引读写逻辑照常编译进来。
enum SharedStore {
    nonisolated(unsafe) static var dataDirectory: URL?
    static func writeCacheMeta(for file: URL, source: String, text: String) {}
}

final class GeoIPStore: @unchecked Sendable {
    static let shared = GeoIPStore()
    /// 自检用的 ASN 表；生产实现从 MaxMind ASN 库查。
    var asnTable: [UInt32: UInt64] = [:]
    func contains(_ code: String, ip: UInt32) -> Bool { false }
    func autonomousSystem(of ip: UInt32) -> (number: UInt64, org: String?)? {
        asnTable[ip].map { ($0, nil) }
    }
}

// MARK: - MITM / NWBridge 替身

/// `LocalProxyServer` 现在会引用 MITM 运行时与 NWConnection→fd 桥。本自检
/// 只验证规则与 UDP/TCP 出口，MITM 分支不会执行；给最小替身，避免把整条
/// BoringSSL/HTTP 依赖拖进探针（与上面的 RuleSetLoader/GeoIPStore 同一做法）。
final class MITMRuntime: @unchecked Sendable {
    enum Decision: Equatable {
        case intercept
        case passthrough(String)
    }
    func shouldIntercept(host: String, port: UInt16) -> Bool { false }
    func decideInterception(clientFD: Int32, host: String, port: UInt16) -> Decision {
        .passthrough("selftest")
    }
    func intercept(clientFD: Int32, host: String, port: UInt16,
                   dialUpstream: @escaping @Sendable (String, UInt16,
                                                       String?) async throws -> ProxyStream) async -> Bool {
        false
    }
}

final class NWConnectionFD: @unchecked Sendable {
    let fd: Int32 = -1
    init?(_ conn: NWConnection) { nil }
    func close() {}
    func writeFromClient(_ data: Data) {}
}

final class FDByteStream: ByteStream, @unchecked Sendable {
    init(fd: Int32) {}
    func send(_ data: Data) async throws {}
    func receive(max: Int) async throws -> Data? { nil }
    func cancel() {}
}

// MARK: - 日志收集

/// rematch 环检测这类结论只出现在日志里，这里接住 Diag 的日志做断言。
final class LogCapture: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [(tag: String, message: String)] = []

    func append(_ tag: String, _ message: String) {
        lock.lock()
        lines.append((tag, message))
        lock.unlock()
    }

    func contains(_ needle: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return lines.contains { $0.tag.contains(needle) || $0.message.contains(needle) }
    }

    func matching(_ needle: String, limit: Int = 3) -> [String] {
        lock.lock(); defer { lock.unlock() }
        return lines.filter { $0.message.contains(needle) }
            .prefix(limit).map { $0.message }
    }
}

// MARK: - SOCKS5 UDP ASSOCIATE 的控制连接替身

/// `handleUDPAssociate` 只依赖控制连接的发送（ASSOCIATE 应答）与 EOF。
/// 用内存流替代 NWConnection：探针读应答里的中继端口，最后用 EOF 结束关联。
final class MockControlStream: ByteStream, @unchecked Sendable {
    // os_unfair_lock 而不是 NSLock：send/receive 是 async 的，NSLock 在
    // async 上下文里会被标记为不可用（Swift 6 报错）。
    private let lockPointer: UnsafeMutablePointer<os_unfair_lock> = {
        let pointer = UnsafeMutablePointer<os_unfair_lock>.allocate(capacity: 1)
        pointer.initialize(to: os_unfair_lock())
        return pointer
    }()
    private var sent: Data?
    private var eof = false
    private var eofWaiters: [CheckedContinuation<Void, Never>] = []

    deinit {
        lockPointer.deinitialize(count: 1)
        lockPointer.deallocate()
    }

    private func lock() { os_unfair_lock_lock(lockPointer) }
    private func unlock() { os_unfair_lock_unlock(lockPointer) }

    func send(_ data: Data) async throws {
        lock(); sent = data; unlock()
    }

    func receive(max: Int) async throws -> Data? {
        lock()
        if eof { unlock(); return nil }
        unlock()
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            lock()
            if eof { unlock(); cont.resume(); return }
            eofWaiters.append(cont)
            unlock()
        }
        return nil
    }

    func cancel() { finish() }

    func finish() {
        lock()
        eof = true
        let waiters = eofWaiters
        eofWaiters.removeAll()
        unlock()
        for waiter in waiters { waiter.resume() }
    }

    /// 等 ASSOCIATE 应答（直接进入 handleUDPAssociate，第一帧就是 BND 应答）。
    func waitForSentData(timeout: TimeInterval) async -> Data? {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            lock(); let data = sent; unlock()
            if let data { return data }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        return nil
    }
}

// MARK: - SOCKS5 UDP 客户端

final class SocksUDPClient {
    private let fd: Int32
    private let relayPort: UInt16

    init?(relayPort: UInt16) {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &addr) { ptr in
            bind(fd, UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr.self),
                 socklen_t(MemoryLayout<sockaddr_in>.size))
        }
        guard rc == 0 else { Darwin.close(fd); return nil }
        self.fd = fd
        self.relayPort = relayPort
    }

    deinit { Darwin.close(fd) }

    func send(_ datagram: Data) -> Bool {
        var target = sockaddr_in()
        target.sin_family = sa_family_t(AF_INET)
        target.sin_port = relayPort.bigEndian
        target.sin_addr.s_addr = inet_addr("127.0.0.1")
        let sent = datagram.withUnsafeBytes { raw -> Int in
            withUnsafePointer(to: &target) { ptr in
                sendto(fd, raw.baseAddress, raw.count, 0,
                       UnsafeRawPointer(ptr).assumingMemoryBound(to: sockaddr.self),
                       socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return sent == datagram.count
    }

    func receive(timeout: TimeInterval) -> Data? {
        // SO_RCVTIMEO 全 0 表示「不超时」，亚秒超时拆成 tv_sec + tv_usec。
        let micros = suseconds_t((timeout * 1_000_000).rounded())
        var tv = timeval(tv_sec: Int(micros / 1_000_000),
                         tv_usec: micros % 1_000_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv,
                   socklen_t(MemoryLayout<timeval>.size))
        var buffer = [UInt8](repeating: 0, count: 65535)
        let n = recv(fd, &buffer, buffer.count, 0)
        guard n > 0 else { return nil }
        return Data(buffer[0..<n])
    }
}

// MARK: - 数据报编解码

enum UDPDatagram {
    static func ipv4Bytes(_ host: String) -> [UInt8]? {
        var addr = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr) { Array($0) }
    }

    static func ipv6Bytes(_ host: String) -> [UInt8]? {
        var addr = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: addr) { Array($0) }
    }

    /// 客户端请求：RSV(2) | FRAG(1) | ATYP | ADDR | PORT | DATA。
    static func request(host: String, port: UInt16, payload: Data) -> Data {
        var bytes: [UInt8] = [0, 0, 0]
        if let addr = ipv4Bytes(host) {
            bytes.append(0x01)
            bytes.append(contentsOf: addr)
        } else if let addr = ipv6Bytes(host) {
            bytes.append(0x04)
            bytes.append(contentsOf: addr)
        } else {
            let name = Array(host.utf8)
            bytes.append(0x03)
            bytes.append(UInt8(name.count))
            bytes.append(contentsOf: name)
        }
        bytes.append(UInt8(port >> 8))
        bytes.append(UInt8(port & 0xff))
        return Data(bytes) + payload
    }

    /// 回包：RSV(2) | FRAG(1) | ATYP | ADDR | PORT | DATA。
    static func response(_ data: Data) -> (atyp: UInt8, host: String, port: UInt16,
                                           payload: Data)? {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else { return nil }
        let host: String
        var offset: Int
        switch bytes[3] {
        case 0x01:
            guard bytes.count >= 10 else { return nil }
            host = "\(bytes[4]).\(bytes[5]).\(bytes[6]).\(bytes[7])"
            offset = 8
        case 0x04:
            guard bytes.count >= 22 else { return nil }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { dst in
                dst.copyBytes(from: bytes[4..<20])
            }
            var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &out, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: out)
            offset = 20
        default:
            return nil
        }
        guard bytes.count >= offset + 2 else { return nil }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        return (bytes[3], host, port, Data(bytes[(offset + 2)...]))
    }
}

// MARK: - 自检主体

enum ProbeError: Error, CustomStringConvertible {
    case timeout
    case badResponse(String)
    var description: String {
        switch self {
        case .timeout: return "超时"
        case .badResponse(let s): return s
        }
    }
}

enum ExpectedOutbound {
    case direct
    case reject
}

@main
struct RematchSelfTestMain {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0
    private static let capture = LogCapture()

    // MARK: 断言

    static func check(_ name: String, _ condition: Bool,
                      _ detail: @autoclosure () -> String = "") {
        if condition {
            passed += 1
            print("PASS \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("FAIL \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    static func withTimeout<T: Sendable>(
        _ seconds: Double,
        _ body: @escaping @Sendable () async throws -> T
    ) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await body() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                throw ProbeError.timeout
            }
            guard let result = try await group.next() else { throw ProbeError.timeout }
            group.cancelAll()
            return result
        }
    }

    // MARK: 生产入口封装

    /// 与 MergedProvider.makeResolver 的 DIRECT/REJECT 分支一致：
    /// 自检不用真实流式节点，rematch 链的终点只验证 DIRECT / REJECT。
    static func resolveOutbound(_ policy: String) -> Outbound? {
        switch policy.uppercased() {
        case "DIRECT": return .direct
        case "REJECT": return .reject
        default: return nil
        }
    }

    static func parseProfile(_ yaml: [String]) -> Profile {
        ProfileYAML.parse(yaml.joined(separator: "\n") + "\n")
    }

    /// 生产规则表构建入口（MergedProvider 调用的同一个 static build）。
    static func buildEngine(_ profile: Profile) -> RuleEngine? {
        RuleEngine.build(ruleLines: profile.rules,
                         engines: [],
                         providers: profile.ruleProviders,
                         subRules: profile.subRules,
                         rematchProxies: RematchTarget.table(from: profile.proxies),
                         resolvePolicy: resolveOutbound)
    }

    static func matchContext(domain: String, port: UInt16) -> MatchContext {
        let loopback = IPPrefix.parseIP("127.0.0.1")
        return MatchContext(destination: loopback ?? 0, port: port, domain: domain,
                            ipProtocol: 6, realIP: loopback)
    }

    // MARK: 逻辑规则（AND / OR / NOT）

    static func logicRuleEngine(_ lines: [String]) -> RuleEngine? {
        RuleEngine.build(ruleLines: lines, engines: [], providers: [:],
                         resolvePolicy: { name in
                             switch name.uppercased() {
                             case "DIRECT": return .direct
                             case "REJECT": return .reject
                             default: return .direct
                             }
                         })
    }

    static func logicContext(_ domain: String, _ proto: UInt8) -> MatchContext {
        MatchContext(destination: 0, port: proto == 6 ? 443 : 443,
                     domain: domain, ipProtocol: proto)
    }

    // MARK: - GEOSITE（最小 protobuf 数据）

    static func varint(_ value: UInt64) -> [UInt8] {
        var v = value; var out: [UInt8] = []
        repeat {
            var byte = UInt8(v & 0x7f); v >>= 7
            if v != 0 { byte |= 0x80 }
            out.append(byte)
        } while v != 0
        return out
    }

    static func field(_ number: Int, _ bytes: [UInt8]) -> [UInt8] {
        var out = varint(UInt64((number << 3) | 2))
        out += varint(UInt64(bytes.count))
        out += bytes
        return out
    }

    static func domain(_ type: Int, _ value: String) -> [UInt8] {
        var out = varint(UInt64((1 << 3) | 0)) + varint(UInt64(type))
        out += field(2, Array(value.utf8))
        return out
    }

    static func geoSite(_ code: String, _ domains: [[UInt8]]) -> [UInt8] {
        var out = field(1, Array(code.utf8))
        for d in domains { out += field(2, d) }
        return out
    }

    static func testGeoSite() {
        print("== GEOSITE ==")
        let cn = geoSite("cn", [
            domain(2, "example.cn"), domain(3, "full.example"),
            domain(0, "keyword"), domain(1, "^regex\\."),
        ])
        let gfw = geoSite("gfw", [domain(2, "blocked.test")])
        var list: [UInt8] = []
        list += field(1, cn); list += field(1, gfw)
        let path = NSTemporaryDirectory() + "geosite-\(UUID().uuidString).dat"
        try? Data(list).write(to: URL(fileURLWithPath: path))
        defer { try? FileManager.default.removeItem(atPath: path) }
        _ = GeoSiteStore.shared.load(path: path)

        check("GEOSITE 解析", ProfileRule.parse("GEOSITE,cn,REJECT")?.kind == .geosite)
        check("GEOSITE 后缀命中", GeoSiteStore.shared.matches("cn", domain: "a.example.cn"))
        check("GEOSITE 自身命中", GeoSiteStore.shared.matches("cn", domain: "example.cn"))
        check("GEOSITE 标签边界", !GeoSiteStore.shared.matches("cn", domain: "notexample.cn"))
        check("GEOSITE Full 命中", GeoSiteStore.shared.matches("cn", domain: "full.example"))
        check("GEOSITE Plain 命中", GeoSiteStore.shared.matches("cn", domain: "xkeywordy"))
        check("GEOSITE Regex 命中", GeoSiteStore.shared.matches("cn", domain: "regex.test"))
        check("GEOSITE 第二个分类", GeoSiteStore.shared.matches("gfw", domain: "a.blocked.test"))
        check("GEOSITE 未知分类", !GeoSiteStore.shared.matches("none", domain: "a.example.cn"))

        if let e = logicRuleEngine(["GEOSITE,cn,REJECT", "MATCH,DIRECT"]) {
            let hit = MatchContext(destination: 0, port: 443,
                                   domain: "a.example.cn", ipProtocol: 6)
            let miss = MatchContext(destination: 0, port: 443,
                                    domain: "other.com", ipProtocol: 6)
            check("GEOSITE 规则命中", e.matchedRule(for: hit)?.policy == "REJECT")
            check("GEOSITE 规则不命中", e.matchedRule(for: miss) == nil
                  || e.finalOutbound != nil)
        } else { check("GEOSITE 规则表构建", false) }
    }

    /// NETWORK / IP-SUFFIX / SRC-IP-CIDR / SRC-IP-CIDR6。
    static func testExtendedMatchRules() {
        print("== 扩展匹配 NETWORK / IP-SUFFIX / SRC-IP-CIDR ==")

        check("NETWORK 解析", ProfileRule.parse("NETWORK,UDP,REJECT")?.kind == .network)
        check("IP-SUFFIX 解析", ProfileRule.parse("IP-SUFFIX,3.4,REJECT")?.kind == .ipSuffix)
        check("SRC-IP-CIDR 解析",
              ProfileRule.parse("SRC-IP-CIDR,10.0.0.0/8,REJECT")?.kind == .srcIPCIDR)
        check("SRC-IP-CIDR6 解析",
              ProfileRule.parse("SRC-IP-CIDR6,fd00::/8,REJECT")?.kind == .srcIPCIDR6)
        check("IN-TYPE 解析", ProfileRule.parse("IN-TYPE,SOCKS5,REJECT")?.kind == .inType)
        check("IP-ASN 解析", ProfileRule.parse("IP-ASN,AS13335,REJECT")?.kind == .ipASN)
        check("IN-PORT 解析", ProfileRule.parse("IN-PORT,11095,REJECT")?.kind == .inPort)

        func engine(_ line: String) -> RuleEngine? {
            logicRuleEngine([line, "MATCH,DIRECT"])
        }
        func ctx(proto: UInt8 = 6, dst: UInt32 = 0, source: UInt32 = 0,
                 source6: [UInt8]? = nil,
                 inType: String? = nil, inPort: UInt16? = nil) -> MatchContext {
            MatchContext(destination: dst, port: 443, domain: nil, ipProtocol: proto,
                         source: source, source6: source6,
                         inType: inType, inPort: inPort)
        }
        // 兜底 MATCH 规则的 policy 是 nil，不能拿 policy 判断「落到了兜底」；
        // 直接看命中的出站。
        func hitsReject(_ e: RuleEngine, _ c: MatchContext) -> Bool {
            guard let m = e.matchedRule(for: c) else { return false }
            return isReject(e.outbound(for: m))
        }
        func hitsDirect(_ e: RuleEngine, _ c: MatchContext) -> Bool {
            guard let m = e.matchedRule(for: c) else {
                // 主列表的普通 MATCH 不由 matchedRule 返回，走 finalOutbound。
                return e.finalOutbound.map(isDirect) ?? false
            }
            return isDirect(e.outbound(for: m))
        }

        if let e = engine("NETWORK,UDP,REJECT") {
            check("NETWORK UDP 命中", hitsReject(e, ctx(proto: 17)))
            check("NETWORK TCP 不命中", hitsDirect(e, ctx(proto: 6)))
        } else { check("NETWORK 规则表构建", false) }

        if let e = engine("IP-SUFFIX,3.4,REJECT") {
            let hit = IPPrefix.parseIP("1.2.3.4") ?? 0
            let miss = IPPrefix.parseIP("1.2.5.6") ?? 0
            check("IP-SUFFIX 后缀命中", hitsReject(e, ctx(dst: hit)))
            check("IP-SUFFIX 不命中", hitsDirect(e, ctx(dst: miss)))
        } else { check("IP-SUFFIX 规则表构建", false) }

        if let e = engine("IP-SUFFIX,1.2.3.4,REJECT") {
            let hit = IPPrefix.parseIP("1.2.3.4") ?? 0
            let miss = IPPrefix.parseIP("11.2.3.4") ?? 0
            check("IP-SUFFIX 精确地址命中", hitsReject(e, ctx(dst: hit)))
            check("IP-SUFFIX 前缀不同的地址不命中", hitsDirect(e, ctx(dst: miss)))
        } else { check("IP-SUFFIX 精确规则表构建", false) }

        if let e = engine("SRC-IP-CIDR,10.0.0.0/8,REJECT") {
            let hit = IPPrefix.parseIP("10.1.2.3") ?? 0
            let miss = IPPrefix.parseIP("192.168.1.1") ?? 0
            check("SRC-IP-CIDR 命中", hitsReject(e, ctx(source: hit)))
            check("SRC-IP-CIDR 不命中", hitsDirect(e, ctx(source: miss)))
            check("SRC-IP-CIDR 无源地址不命中",
                  hitsDirect(e, ctx(source: 0)))
        } else { check("SRC-IP-CIDR 规则表构建", false) }

        if let e = engine("SRC-IP-CIDR6,fd00::/8,REJECT") {
            let hit: [UInt8] = [0xfd, 0x00] + [UInt8](repeating: 0, count: 13) + [0x01]
            let miss: [UInt8] = [0x20, 0x01, 0x0d, 0xb8]
                + [UInt8](repeating: 0, count: 11) + [0x01]
            check("SRC-IP-CIDR6 命中", hitsReject(e, ctx(source6: hit)))
            check("SRC-IP-CIDR6 不命中", hitsDirect(e, ctx(source6: miss)))
        } else { check("SRC-IP-CIDR6 规则表构建", false) }

        if let e = engine("AND,((NETWORK,UDP),(SRC-IP-CIDR,10.0.0.0/8)),REJECT") {
            let src = IPPrefix.parseIP("10.1.2.3") ?? 0
            check("NETWORK+SRC 逻辑命中",
                  hitsReject(e, ctx(proto: 17, source: src)))
            check("NETWORK+SRC 协议不符不命中",
                  hitsDirect(e, ctx(proto: 6, source: src)))
        } else { check("NETWORK+SRC 逻辑规则构建", false) }

        if let e = engine("NETWORK,ICMP,REJECT") {
            check("非法 NETWORK 被丢弃", hitsDirect(e, ctx(proto: 6)))
        } else { check("非法 NETWORK 规则表构建", false) }

        if let e = engine("IN-TYPE,SOCKS5,REJECT") {
            check("IN-TYPE SOCKS5 命中",
                  hitsReject(e, ctx(inType: "SOCKS5")))
            check("IN-TYPE TUN 不命中", hitsDirect(e, ctx(inType: "TUN")))
            check("IN-TYPE 无值不命中", hitsDirect(e, ctx()))
        } else { check("IN-TYPE 规则表构建", false) }

        if let e = engine("IN-TYPE,SOCKS,REJECT") {
            check("IN-TYPE SOCKS 是 SOCKS5 别名",
                  hitsReject(e, ctx(inType: "SOCKS5")))
        } else { check("IN-TYPE 别名规则表构建", false) }

        if let e = engine("IN-PORT,11095,REJECT") {
            check("IN-PORT 精确命中",
                  hitsReject(e, ctx(inPort: 11095)))
            check("IN-PORT 不同端口不命中",
                  hitsDirect(e, ctx(inPort: 11096)))
            check("IN-PORT 无端口不命中", hitsDirect(e, ctx()))
        } else { check("IN-PORT 规则表构建", false) }

        if let e = engine("AND,((IN-TYPE,HTTP),(IN-PORT,11096)),REJECT") {
            check("IN-TYPE+IN-PORT 逻辑命中",
                  hitsReject(e, ctx(inType: "HTTP", inPort: 11096)))
            check("IN-TYPE+IN-PORT 端口不符不命中",
                  hitsDirect(e, ctx(inType: "HTTP", inPort: 11095)))
        } else { check("IN-TYPE+IN-PORT 规则表构建", false) }

        let asnIP = IPPrefix.parseIP("1.2.3.4") ?? 0
        GeoIPStore.shared.asnTable[asnIP] = 13335
        if let e = engine("IP-ASN,AS13335,REJECT") {
            check("IP-ASN 命中", hitsReject(e, ctx(dst: asnIP)))
        } else { check("IP-ASN 规则表构建", false) }
        if let e = engine("IP-ASN,13335,REJECT") {
            check("IP-ASN 纯数字写法", hitsReject(e, ctx(dst: asnIP)))
        } else { check("IP-ASN 纯数字规则表构建", false) }
        if let e = engine("IP-ASN,AS64500,REJECT") {
            check("IP-ASN 不同 AS 不命中", hitsDirect(e, ctx(dst: asnIP)))
        } else { check("IP-ASN 不同 AS 规则表构建", false) }
        if let e = engine("IP-ASN,not-a-number,REJECT") {
            check("非法 IP-ASN 被丢弃", hitsDirect(e, ctx(dst: asnIP)))
        } else { check("非法 IP-ASN 规则表构建", false) }

        if let e = engine("IN-TYPE,QUIC,REJECT") {
            check("非法 IN-TYPE 被丢弃",
                  hitsDirect(e, ctx(inType: "QUIC")))
        } else { check("非法 IN-TYPE 规则表构建", false) }
    }

    // MARK: 规则集（紧凑域名集合）

    static func testRuleSet() {
        print("== 规则集：预处理索引 ==")
        writeRuleSet("first", [
            "DOMAIN,exact.example",
            "DOMAIN-SUFFIX,suffix.example",
            "IP-CIDR,10.99.0.0/16",
        ])
        writeRuleSet("second", ["DOMAIN-SUFFIX,other.example"])
        let yamlLines = [
            "rules:",
            "  - RULE-SET,first,DIRECT",
            "  - RULE-SET,second,REJECT",
            "  - MATCH,DIRECT",
        ]
        guard let engine = buildEngine(parseProfile(yamlLines)) else {
            check("规则集/规则表构建", false, "nil")
            return
        }
        func source(_ domain: String) -> String? {
            engine.matchedRule(for: matchContext(domain: domain, port: 443))?.source
        }
        check("规则集/DOMAIN 命中", source("exact.example") == "RULE-SET,first,DIRECT",
              source("exact.example") ?? "nil")
        check("规则集/DOMAIN 不命中子域", source("a.exact.example") == nil,
              source("a.exact.example") ?? "nil")
        check("规则集/DOMAIN-SUFFIX 命中自身", source("suffix.example") == "RULE-SET,first,DIRECT",
              source("suffix.example") ?? "nil")
        check("规则集/DOMAIN-SUFFIX 命中子域", source("a.b.suffix.example") == "RULE-SET,first,DIRECT",
              source("a.b.suffix.example") ?? "nil")
        check("规则集/DOMAIN-SUFFIX 不命中伪后缀", source("evilsuffix.example") == nil,
              source("evilsuffix.example") ?? "nil")
        check("规则集/第二个规则集命中", source("x.other.example") == "RULE-SET,second,REJECT",
              source("x.other.example") ?? "nil")
        let ip = IPPrefix.parseIP("10.99.1.2") ?? 0
        let ipCtx = MatchContext(destination: ip, port: 443, domain: nil,
                                 ipProtocol: 6, realIP: ip)
        check("规则集/混入 IP-CIDR 仍生效",
              engine.matchedRule(for: ipCtx)?.source == "IP-CIDR,10.99.0.0/16,DIRECT",
              engine.matchedRule(for: ipCtx)?.source ?? "nil")
        if let file = RuleSetLoader.indexFile(for: "first") {
            check("规则集/索引已落盘", FileManager.default.fileExists(atPath: file.path))
        } else {
            check("规则集/索引已落盘", false, "无路径")
        }

        // 规则集原文不变、缓存内容刷新时，签名必须变，否则规则表不会重建。
        let before = engine.signature()
        let policyChanged = [
            "rules:",
            "  - RULE-SET,first,REJECT",
            "  - RULE-SET,second,REJECT",
            "  - MATCH,DIRECT",
        ]
        if let e = buildEngine(parseProfile(policyChanged)) {
            check("规则集/策略变化改变签名", e.signature() != before)
        } else {
            check("规则集/策略变化改变签名", false, "nil")
        }

        // 下载/刷新路径：load() 之后索引必须已经落盘，扩展只读它。
        if let dir = SharedStore.dataDirectory {
            let local = dir.appendingPathComponent("local-ruleset.txt")
            try? "DOMAIN,local.example\n".write(to: local, atomically: true, encoding: .utf8)
            _ = RuleSetLoader.load(source: local.path, behavior: "classical")
            let idx = RuleSetLoader.indexFile(for: local.path)
            check("规则集/加载后索引落盘",
                  idx.map { FileManager.default.fileExists(atPath: $0.path) } ?? false)
        } else {
            check("规则集/加载后索引落盘", false, "无临时目录")
        }

        writeRuleSet("first", [
            "DOMAIN,exact.example",
            "DOMAIN-SUFFIX,fresh.example",
        ], touch: Date().addingTimeInterval(60))
        if let rebuilt = buildEngine(parseProfile(yamlLines)) {
            check("规则集/内容刷新改变签名", rebuilt.signature() != before)
            check("规则集/刷新后新条目命中",
                  rebuilt.matchedRule(for: matchContext(domain: "a.fresh.example", port: 443)) != nil)
            check("规则集/刷新后旧条目不再命中",
                  rebuilt.matchedRule(for: matchContext(domain: "a.b.suffix.example", port: 443)) == nil)
        } else {
            check("规则集/内容刷新改变签名", false, "nil")
        }
    }

    static func writeRuleSet(_ source: String, _ lines: [String], touch: Date? = nil) {
        guard let file = RuleSetLoader.cacheFile(for: source) else { return }
        try? lines.joined(separator: "\n").appending("\n")
            .write(to: file, atomically: true, encoding: .utf8)
        if let touch {
            try? FileManager.default.setAttributes([.modificationDate: touch],
                                                   ofItemAtPath: file.path)
        }
    }

    static func testLogicalRules() {
        print("== 逻辑规则 AND / OR / NOT ==")

        // 解析：括号里的逗号不能被当成分段
        let and = ProfileRule.parse("AND,((DOMAIN-SUFFIX,example.com),(PROTOCOL,TCP)),PROXY")
        check("AND 解析", and?.kind == .and && and?.children.count == 2
              && and?.policy == "PROXY")
        check("AND 子条件保留类型",
              and?.children.first?.kind == .domainSuffix
              && and?.children.first?.value == "example.com")

        // 匹配：AND 要求全部子条件命中
        if let engine = logicRuleEngine([
            "AND,((DOMAIN-SUFFIX,example.com),(PROTOCOL,TCP)),PROXY",
        ]) {
            check("AND 命中", engine.matchedRule(for: logicContext("www.example.com", 6))?
                  .policy == "PROXY")
            check("AND 协议不符不命中",
                  engine.matchedRule(for: logicContext("www.example.com", 17)) == nil)
            check("AND 域名不符不命中",
                  engine.matchedRule(for: logicContext("other.com", 6)) == nil)
        } else {
            check("AND 引擎构建", false)
        }

        // OR：任一命中
        if let engine = logicRuleEngine([
            "OR,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT",
        ]) {
            check("OR 命中 a", engine.matchedRule(for: logicContext("a.com", 6))?
                  .policy == "DIRECT")
            check("OR 命中 b", engine.matchedRule(for: logicContext("b.com", 6))?
                  .policy == "DIRECT")
            check("OR 都不命中", engine.matchedRule(for: logicContext("c.com", 6)) == nil)
        } else {
            check("OR 引擎构建", false)
        }

        // NOT：恰好一个子条件，取反
        if let engine = logicRuleEngine(["NOT,((DOMAIN,ads.com)),REJECT"]) {
            check("NOT 对非目标命中",
                  engine.matchedRule(for: logicContext("news.com", 6))?.policy == "REJECT")
            check("NOT 对目标不命中",
                  engine.matchedRule(for: logicContext("ads.com", 6)) == nil)
        } else {
            check("NOT 引擎构建", false)
        }

        // 嵌套：AND(OR(...), PROTOCOL)
        if let engine = logicRuleEngine([
            "AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(PROTOCOL,TCP)),PROXY",
        ]) {
            check("嵌套逻辑命中", engine.matchedRule(for: logicContext("b.com", 6))?
                  .policy == "PROXY")
            check("嵌套逻辑协议不符",
                  engine.matchedRule(for: logicContext("b.com", 17)) == nil)
            check("嵌套逻辑域名不符",
                  engine.matchedRule(for: logicContext("c.com", 6)) == nil)
        } else {
            check("嵌套逻辑引擎构建", false)
        }

        // 逻辑规则里的 IP 条件必须让引擎要求 DNS 解析真实 IP
        if let engine = logicRuleEngine([
            "AND,((IP-CIDR,10.0.0.0/8),(PROTOCOL,TCP)),DIRECT",
        ]) {
            check("逻辑规则触发 needsResolvedIP", engine.needsResolvedIP)
            check("逻辑 IP-CIDR 命中",
                  engine.matchedRule(for: MatchContext(
                    destination: IPPrefix.parseIP("10.1.2.3") ?? 0, port: 443,
                    domain: nil, ipProtocol: 6,
                    realIP: IPPrefix.parseIP("10.1.2.3"))) != nil)
        } else {
            check("逻辑 IP 引擎构建", false)
        }

        // 非法语法必须在解析期拒绝，不能静默变成别的规则
        let invalid = [
            "NOT,((DOMAIN,a),(DOMAIN,b)),X",          // NOT 只能一个子条件
            "AND,(DOMAIN,a),X",                        // payload 必须整体带括号
            "AND,((MATCH),(DOMAIN,a)),X",              // MATCH 不能作子条件
            "AND,((RULE-SET,foo),(DOMAIN,a)),X",       // RULE-SET 不能作子条件
            "AND,((DOMAIN,a),(PROTOCOL,TCP),X",        // 缺右括号
            "AND,((DOMAIN,a),(DOMAIN,b))",             // 缺策略
            "NOT,((DOMAIN,a),),X",                     // 空子条件
            "AND,(),X",                                // 空 payload
        ]
        for line in invalid {
            check("非法逻辑规则被拒绝：\(line)", ProfileRule.parse(line) == nil)
        }

        // 子条件无法在连接层判定（UA）时，整条规则必须明确失效
        check("UA 子条件的逻辑规则不生效",
              logicRuleEngine(["AND,((USER-AGENT,foo*),(PROTOCOL,TCP)),PROXY"]) == nil)

        // YAML 解析不能把逻辑规则按逗号拆开
        let yaml = ProfileYAML.parse("""
        proxies: []
        rules:
          - AND,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT
        """)
        check("YAML 保留逻辑规则原文",
              yaml.rules == ["AND,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT"],
              "\(yaml.rules)")
    }

    static func isDirect(_ outbound: Outbound) -> Bool {
        if case .direct = outbound { return true }
        return false
    }

    static func isReject(_ outbound: Outbound) -> Bool {
        if case .reject = outbound { return true }
        return false
    }

    static func payload(_ size: Int) -> Data {
        Data((0..<size).map { UInt8($0 % 251) })
    }

    // MARK: TCP 真实连接

    static func connectDirect(host: String, port: UInt16) async throws -> ProxyStream {
        try await withCheckedThrowingContinuation { cont in
            DirectEgress.dial(host: host, port: port, queue: .global()) { result in
                switch result {
                case .success(let stream): cont.resume(returning: stream)
                case .failure(let error): cont.resume(throwing: error)
                }
            }
        }
    }

    static func sendAll(_ stream: ProxyStream, _ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            stream.send(data) { error in
                if let error { cont.resume(throwing: error) } else { cont.resume() }
            }
        }
    }

    static func readExactly(_ stream: ProxyStream, _ count: Int) async throws -> Data {
        var out = Data()
        while out.count < count {
            let chunk: Data? = try await withCheckedThrowingContinuation { cont in
                stream.receive(maximumLength: count - out.count) { data, _, error in
                    if let error { cont.resume(throwing: error) }
                    else { cont.resume(returning: data) }
                }
            }
            guard let chunk, !chunk.isEmpty else { throw ProbeError.timeout }
            out.append(chunk)
        }
        return out
    }

    // MARK: 用例

    /// 规则判定 + （可选）真实 TCP 回显。
    static func tcpCase(_ name: String, yaml: [String], domain: String, port: UInt16,
                        expectedSource: String, expected: ExpectedOutbound) async {
        let profile = parseProfile(yaml)
        if let error = RematchTarget.validationError(proxies: profile.proxies,
                                                      rules: profile.rules,
                                                      subRules: profile.subRules)
            ?? profile.parseIssues.first {
            check("\(name)/配置校验", false, error)
            return
        }
        guard let engine = buildEngine(profile) else {
            check("\(name)/规则表构建", false, "nil")
            return
        }
        let ctx = matchContext(domain: domain, port: port)
        guard let rule = engine.matchedRule(for: ctx) else {
            check("\(name)/命中规则", false, "nil")
            return
        }
        check("\(name)/规则来源", rule.source == expectedSource,
              "期望「\(expectedSource)」实际「\(rule.source)」")
        let outbound = engine.outbound(for: rule)
        switch expected {
        case .reject:
            check("\(name)/出站=REJECT", isReject(outbound),
                  "实际 \(outbound.displayName)")
        case .direct:
            check("\(name)/出站=DIRECT", isDirect(outbound),
                  "实际 \(outbound.displayName)")
            guard isDirect(outbound) else { return }
            do {
                let stream = try await connectDirect(host: "127.0.0.1", port: port)
                defer { stream.cancel() }
                for size in [32, 1200, 8192] {
                    let payload = payload(size)
                    try await sendAll(stream, payload)
                    let echoed = try await withTimeout(5) {
                        try await readExactly(stream, size)
                    }
                    check("\(name)/TCP 真实回显 \(size)B", echoed == payload,
                          "长度 \(echoed.count)/\(size)")
                }
            } catch {
                check("\(name)/TCP 真实回显", false, "\(error)")
            }
        }
    }

    /// UDP：驱动生产 LocalProxyServer.handleUDPAssociate → 真实 UDP echo。
    static func udpCase(_ name: String, engine: RuleEngine, domain: String,
                        port: UInt16, expectEcho: Bool) async {
        LocalProxyServer.shared.configure(
            ruleEngine: engine, uaRules: nil,
            skipProxy: [], directRoutes: [],
            resolveDirect: { host in
                host.caseInsensitiveCompare(domain) == .orderedSame
                    ? IPPrefix.parseIP("127.0.0.1") : nil
            })
        let control = MockControlStream()
        let server = Task { try await LocalProxyServer.shared.handleUDPAssociate(control) }
        guard let reply = await control.waitForSentData(timeout: 3), reply.count >= 10 else {
            check("\(name)/UDP ASSOCIATE", false, "未拿到 BND 应答")
            control.finish()
            _ = try? await server.value
            return
        }
        let relayPort = UInt16(reply[8]) << 8 | UInt16(reply[9])
        guard let client = SocksUDPClient(relayPort: relayPort) else {
            check("\(name)/UDP 客户端", false, "socket 创建失败")
            control.finish()
            _ = try? await server.value
            return
        }
        let payload = payload(1200)
        check("\(name)/UDP 发送", client.send(
            UDPDatagram.request(host: domain, port: port, payload: payload)))
        let response = client.receive(timeout: 1.0)
        if expectEcho {
            guard let response, let parsed = UDPDatagram.response(response) else {
                check("\(name)/UDP 真实回显", false, "无回包/回包非法")
                control.finish()
                _ = try? await server.value
                return
            }
            check("\(name)/UDP 真实回显逐字节一致", parsed.payload == payload,
                  "长度 \(parsed.payload.count)/\(payload.count)")
            check("\(name)/UDP 回包地址", parsed.host == "127.0.0.1" && parsed.port == port,
                  "实际 \(parsed.host):\(parsed.port)")
        } else {
            check("\(name)/UDP 无回包", response == nil,
                  "收到 \(response?.count ?? 0)B")
        }
        control.finish()
        _ = try? await withTimeout(5) { try await server.value }
    }

    static func validationCase(_ name: String, yaml: [String], needle: String) {
        let profile = parseProfile(yaml)
        let error = profile.parseIssues.first
            ?? RematchTarget.validationError(proxies: profile.proxies,
                                             rules: profile.rules,
                                             subRules: profile.subRules)
        check("\(name)/明确报错", (error ?? "").contains(needle),
              "实际：\(error ?? "nil")")
    }

    // MARK: 配置文本

    // rematch 的**严格 mihomo 语义**：命中 rematch 后从规则列表开头重新匹配。
    // 因此 REMATCH-NAME 必须写在触发 rematch 的那条规则**之前**；写在后面
    // 会再次命中同一条 rematch 规则，形成 self-cycle（mihomo 同样是环检测）。
    static let mainYAML = [
        "proxies:",
        "  - name: rematch-out",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "rules:",
        "  - REMATCH-NAME,alpha,DIRECT",
        "  - DOMAIN-SUFFIX,rematch.test,rematch-out",
        "  - MATCH,REJECT",
    ]

    /// 任务描述里「DOMAIN-SUFFIX 在前、REMATCH-NAME 在后」的字面顺序：
    /// 按 mihomo 源码会再次命中同一条 rematch 规则 → self-cycle。这里把它
    /// 作为负向用例，证明我们严格复刻了「从头重匹配 + 环检测」，而不是
    /// 自作主张跳过错配。
    static let literalOrderYAML = [
        "proxies:",
        "  - name: rematch-out",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "rules:",
        "  - DOMAIN-SUFFIX,rematch-literal.test,rematch-out",
        "  - REMATCH-NAME,alpha,DIRECT",
        "  - MATCH,REJECT",
    ]

    /// REMATCH-NAME 的 `/` 多名字匹配（mihomo NewRematchName 语义）。
    static let multiNameYAML = [
        "proxies:",
        "  - name: rematch-out",
        "    type: rematch",
        "    target-rematch-name: beta",
        "rules:",
        "  - REMATCH-NAME,alpha/beta,DIRECT",
        "  - DOMAIN-SUFFIX,multi.test,rematch-out",
        "  - MATCH,REJECT",
    ]

    static let orderYAML = [
        "proxies:",
        "  - name: rematch-out",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "rules:",
        "  - REMATCH-NAME,alpha,REJECT",
        "  - DOMAIN-SUFFIX,order.test,rematch-out",
        "  - MATCH,DIRECT",
    ]

    static let subDirectYAML = [
        "proxies:",
        "  - name: rematch-sub",
        "    type: rematch",
        "    target-sub-rule: sub1",
        "sub-rules:",
        "  sub1:",
        "    - MATCH,DIRECT",
        "rules:",
        "  - DOMAIN-SUFFIX,sub.test,rematch-sub",
        "  - MATCH,REJECT",
    ]

    static let subRejectYAML = [
        "proxies:",
        "  - name: rematch-sub",
        "    type: rematch",
        "    target-sub-rule: sub1",
        "sub-rules:",
        "  sub1:",
        "    - MATCH,REJECT",
        "rules:",
        "  - DOMAIN-SUFFIX,sub-reject.test,rematch-sub",
        "  - MATCH,DIRECT",
    ]

    static let bothYAML = [
        "proxies:",
        "  - name: rematch-both",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "    target-sub-rule: sub1",
        "sub-rules:",
        "  sub1:",
        "    - REMATCH-NAME,alpha,DIRECT",
        "    - MATCH,REJECT",
        "rules:",
        "  - DOMAIN-SUFFIX,both.test,rematch-both",
        "  - MATCH,REJECT",
    ]

    static let subNoMatchYAML = [
        "proxies:",
        "  - name: rematch-empty",
        "    type: rematch",
        "    target-sub-rule: sub-empty",
        "sub-rules:",
        "  sub-empty:",
        "    - DOMAIN,never.invalid,REJECT",
        "rules:",
        "  - DOMAIN-SUFFIX,fallback.test,rematch-empty",
        "  - MATCH,REJECT",
    ]

    static let cycleYAML = [
        "proxies:",
        "  - name: rematch-a",
        "    type: rematch",
        "    target-rematch-name: beta",
        "  - name: rematch-b",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "rules:",
        "  - DOMAIN-SUFFIX,cycle.test,rematch-a",
        "  - REMATCH-NAME,beta,rematch-b",
        "  - REMATCH-NAME,alpha,rematch-a",
        "  - MATCH,REJECT",
    ]

    static let selfCycleYAML = [
        "proxies:",
        "  - name: rematch-self",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "rules:",
        "  - DOMAIN-SUFFIX,self.test,rematch-self",
        "  - REMATCH-NAME,alpha,rematch-self",
        "  - MATCH,REJECT",
    ]

    static let badEmptyYAML = [
        "proxies:",
        "  - name: bad-rematch",
        "    type: rematch",
        "rules:",
        "  - MATCH,DIRECT",
    ]

    static let badSubRuleYAML = [
        "proxies:",
        "  - name: bad-rematch",
        "    type: rematch",
        "    target-sub-rule: nope",
        "rules:",
        "  - MATCH,DIRECT",
    ]

    static let badNameYAML = [
        "proxies:",
        "  - name: rematch-out",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "rules:",
        "  - REMATCH-NAME,beta,DIRECT",
        "  - MATCH,REJECT",
    ]

    static let badDuplicateYAML = [
        "proxies:",
        "  - name: dup-rematch",
        "    type: rematch",
        "    target-rematch-name: a",
        "  - name: dup-rematch",
        "    type: rematch",
        "    target-rematch-name: b",
        "rules:",
        "  - MATCH,DIRECT",
    ]

    static let badDuplicateSubRuleYAML = [
        "sub-rules:",
        "  sub1:",
        "    - MATCH,DIRECT",
        "  sub1:",
        "    - MATCH,REJECT",
        "rules:",
        "  - MATCH,DIRECT",
    ]

    static let badEmptyNameYAML = [
        "proxies:",
        "  - name: rematch-out",
        "    type: rematch",
        "    target-rematch-name: alpha",
        "rules:",
        "  - REMATCH-NAME,,DIRECT",
        "  - MATCH,REJECT",
    ]

    // MARK: 主流程

    static func main() async {
        signal(SIGPIPE, SIG_IGN)
        guard CommandLine.arguments.count >= 3,
              let tcpPort = UInt16(CommandLine.arguments[1]),
              let udpPort = UInt16(CommandLine.arguments[2]) else {
            print("用法：rematch-selftest <tcp-echo-port> <udp-echo-port>")
            exit(2)
        }
        let tempData = FileManager.default.temporaryDirectory
            .appendingPathComponent("flame-ruleset-selftest-\(getpid())", isDirectory: true)
        try? FileManager.default.createDirectory(at: tempData, withIntermediateDirectories: true)
        SharedStore.dataDirectory = tempData
        defer { try? FileManager.default.removeItem(at: tempData) }

        Diag.sink = { tag, message in capture.append(tag, message) }
        print("== rematch 自检（TCP echo 127.0.0.1:\(tcpPort) / UDP echo 127.0.0.1:\(udpPort)）")

        testLogicalRules()
        testExtendedMatchRules()
        testRuleSet()
        testGeoSite()

        // ── 0. 配置解析：sub-rules / rematch 节点字段 / 序列化往返 ─────────
        let yamlText = subDirectYAML.joined(separator: "\n") + "\n"
        let parsed = ProfileYAML.parse(yamlText)
        check("解析/rematch 节点字段", parsed.proxies.count == 1
              && parsed.proxies[0].type == "rematch"
              && parsed.proxies[0].fields["target-sub-rule"] == "sub1")
        check("解析/sub-rules 内容", parsed.subRules["sub1"] == ["MATCH,DIRECT"],
              "实际 \(parsed.subRules)")
        check("解析/无结构性错误", parsed.parseIssues.isEmpty, "\(parsed.parseIssues)")
        let roundtrip = ProfileYAML.parse(ProfileYAML.serialize(parsed))
        check("序列化往返/sub-rules 不丢", roundtrip.subRules == parsed.subRules
              && roundtrip.rules == parsed.rules && roundtrip.proxies == parsed.proxies)

        // 不含 rematch/sub-rules 的配置：默认路径解析结果必须保持空。
        let plain = ProfileYAML.parse([
            "proxies:",
            "  - name: p1",
            "    type: socks5",
            "    server: 127.0.0.1",
            "    port: 1080",
            "rules:",
            "  - DOMAIN-SUFFIX,example.com,p1",
            "  - MATCH,DIRECT",
        ].joined(separator: "\n") + "\n")
        check("解析/默认路径无新增副作用",
              plain.subRules.isEmpty && plain.parseIssues.isEmpty
              && ProfileYAML.serialize(plain).contains("rules:"))

        // ── 1. 主 rules：dom 命中 rematch 出站 → REMATCH-NAME 重匹配 → DIRECT ──
        await tcpCase("主rules/REMATCH-NAME", yaml: mainYAML, domain: "rematch.test",
                      port: tcpPort, expectedSource: "REMATCH-NAME,alpha,DIRECT",
                      expected: .direct)
        if let engine = buildEngine(parseProfile(mainYAML)) {
            await udpCase("主rules/REMATCH-NAME", engine: engine, domain: "rematch.test",
                          port: udpPort, expectEcho: true)
        } else {
            check("主rules/UDP 规则表构建", false, "nil")
        }

        // ── 1b. REMATCH-NAME 多名字（alpha/beta，metadata=beta）────────────
        await tcpCase("主rules/REMATCH-NAME 多名字", yaml: multiNameYAML,
                      domain: "multi.test", port: tcpPort,
                      expectedSource: "REMATCH-NAME,alpha/beta,DIRECT",
                      expected: .direct)

        // ── 2. 顺序语义：重匹配从列表开头开始（REMATCH-NAME 在 DOMAIN-SUFFIX 之前）──
        await tcpCase("顺序/从头重匹配", yaml: orderYAML, domain: "order.test",
                      port: tcpPort, expectedSource: "REMATCH-NAME,alpha,REJECT",
                      expected: .reject)

        // 字面顺序（DOMAIN 在前）→ 再次命中同一条 rematch 规则 → self-cycle。
        // 这是 mihomo 的严格语义：不允许「悄悄跳过错配的 rematch」。
        if let engine = buildEngine(parseProfile(literalOrderYAML)) {
            let rule = engine.matchedRule(for: matchContext(domain: "rematch-literal.test",
                                                            port: tcpPort))
            check("顺序/字面顺序触发环检测",
                  rule?.source.hasPrefix("REMATCH-CYCLE(") ?? false,
                  "实际 \(rule?.source ?? "nil")")
            check("顺序/环检测出站=REJECT",
                  isReject(engine.outbound(for: rule ?? RoutingRule(
                      match: .final, outbound: .direct, source: ""))))
        } else {
            check("顺序/字面顺序规则表构建", false, "nil")
        }

        // ── 3. sub-rules：target-sub-rule 切表后 MATCH,DIRECT / MATCH,REJECT ──
        await tcpCase("sub-rules/DIRECT", yaml: subDirectYAML, domain: "sub.test",
                      port: tcpPort, expectedSource: "MATCH,DIRECT", expected: .direct)
        await tcpCase("sub-rules/REJECT", yaml: subRejectYAML, domain: "sub-reject.test",
                      port: tcpPort, expectedSource: "MATCH,REJECT", expected: .reject)
        if let engine = buildEngine(parseProfile(subDirectYAML)) {
            await udpCase("sub-rules/DIRECT", engine: engine, domain: "sub.test",
                          port: udpPort, expectEcho: true)
        }
        if let engine = buildEngine(parseProfile(subRejectYAML)) {
            await udpCase("sub-rules/REJECT", engine: engine, domain: "sub-reject.test",
                          port: udpPort, expectEcho: false)
        }

        // ── 4. 两个 target 同时配置（mihomo 允许）──────────────────────────
        await tcpCase("both/target 同时配置", yaml: bothYAML, domain: "both.test",
                      port: tcpPort, expectedSource: "REMATCH-NAME,alpha,DIRECT",
                      expected: .direct)

        // ── 5. 子规则列表耗尽且没有 MATCH → DIRECT（mihomo getRules 语义）──
        await tcpCase("sub-rules/无命中回退", yaml: subNoMatchYAML, domain: "fallback.test",
                      port: tcpPort,
                      expectedSource: "SUB-RULE[sub-empty]:列表无命中→DIRECT",
                      expected: .direct)
        if let engine = buildEngine(parseProfile(subNoMatchYAML)) {
            await udpCase("sub-rules/无命中回退", engine: engine, domain: "fallback.test",
                          port: udpPort, expectEcho: true)
        }

        // ── 6. 环检测：A→B→A ─────────────────────────────────────────────
        if let engine = buildEngine(parseProfile(cycleYAML)) {
            let rule = engine.matchedRule(for: matchContext(domain: "cycle.test",
                                                            port: tcpPort))
            check("环检测/A→B→A 明确检测",
                  (rule?.source.hasPrefix("REMATCH-CYCLE(") ?? false)
                  && isReject(engine.outbound(for: rule ?? RoutingRule(
                        match: .final, outbound: .direct, source: ""))),
                  "实际 \(rule?.source ?? "nil")")
            check("环检测/日志明确报出", capture.contains("[REMATCH] 环检测"),
                  "日志 \(capture.matching("REMATCH").joined(separator: " | "))")
            await udpCase("环检测/A→B→A", engine: engine, domain: "cycle.test",
                          port: udpPort, expectEcho: false)
        } else {
            check("环检测/规则表构建", false, "nil")
        }

        // ── 7. 自环 A→A ──────────────────────────────────────────────────
        if let engine = buildEngine(parseProfile(selfCycleYAML)) {
            let rule = engine.matchedRule(for: matchContext(domain: "self.test",
                                                            port: tcpPort))
            check("环检测/A→A 明确检测",
                  rule?.source.hasPrefix("REMATCH-CYCLE(") ?? false,
                  "实际 \(rule?.source ?? "nil")")
        } else {
            check("环检测/A→A 规则表构建", false, "nil")
        }

        // ── 8. 非法配置必须明确报错（不静默）──────────────────────────────
        validationCase("负向/target 都为空", yaml: badEmptyYAML, needle: "都为空")
        validationCase("负向/sub-rule 名字不存在", yaml: badSubRuleYAML, needle: "不存在")
        validationCase("负向/REMATCH-NAME 名字不存在", yaml: badNameYAML, needle: "beta")
        validationCase("负向/rematch 出站重名", yaml: badDuplicateYAML, needle: "重名")
        validationCase("负向/sub-rules 名字重复", yaml: badDuplicateSubRuleYAML,
                       needle: "重复")
        validationCase("负向/REMATCH-NAME 名字为空", yaml: badEmptyNameYAML,
                       needle: "格式非法")

        // ── 9. 合法配置不误报 ─────────────────────────────────────────────
        for (name, yaml) in [("主rules", mainYAML), ("sub-rules", subDirectYAML),
                             ("环配置", cycleYAML)] {
            let profile = parseProfile(yaml)
            let error = profile.parseIssues.first
                ?? RematchTarget.validationError(proxies: profile.proxies,
                                                 rules: profile.rules,
                                                 subRules: profile.subRules)
            check("正向/\(name)校验通过", error == nil, error ?? "")
        }

        print("== 结果：PASS \(passed) / FAIL \(failed)")
        if failed > 0 { exit(1) }
    }
}
