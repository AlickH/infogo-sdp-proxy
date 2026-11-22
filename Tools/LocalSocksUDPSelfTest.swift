import Foundation
import Network
import Darwin

// 本地 SOCKS5 UDP ASSOCIATE 自检。
//
// 直接驱动 `LocalProxyServer.handleUDPAssociate` 的真实运行路径（不监听
// 11095/11096，避免与本机正在运行的 SDP 抢端口），用 Python 起的
// IPv4 127.0.0.1 / IPv6 ::1 回声验证：
//   - 客户端请求头 ATYP=0x01 / 0x03(域名) / 0x04(IPv6) 三种目标；
//   - 回包 header 用**目标**地址族（IPv4 4 字节 / IPv6 16 字节），
//     域名目标回解析后的 IP，不再用客户端源地址；
//   - 32/1200/8192B 载荷逐字节一致（含 DIRECT UDP 出口）；
//   - FRAG≠0、未知 ATYP、长度不足的数据报被丢弃且关联不崩；
//   - DIRECT TCP 的回环直连（127.0.0.1 / ::1）也通（DirectEgress 回环回归）。
//
// 编译方式见 scripts/run-local-socks-udp-selftest.sh：本文件与 LocalProxyServer
// 及其最小依赖一起编译，下面「自检替身」段补上 NE 目标里不在编译范围内的类型。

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

struct MatchContext {
    let destination: UInt32
    var destination6: [UInt8]? = nil
    let port: UInt16?
    let domain: String?
    var ipProtocol: UInt8? = nil
    var source: UInt32 = 0
    var source6: [UInt8]? = nil
    var inType: String? = nil
    var inPort: UInt16? = nil
    var sniffedProtocol: String? = nil
    var realIP: UInt32? = nil
}

final class RuleEngine: @unchecked Sendable {
    var needsResolvedIP = false
    var finalOutbound: Outbound? = nil
    func matchedRule(for ctx: MatchContext) -> Int? { nil }
    func outbound(for rule: Int) -> Outbound { .direct }
}

struct UserAgentRules {
    struct Rule {}
    enum Action { case reject, direct, tunnel }
    static func decision(_ rules: [Rule], userAgent: String?) -> Action? { nil }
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

// MARK: - 控制连接替身：承载 SOCKS5 UDP ASSOCIATE 的 TCP 控制连接语义

/// `handleUDPAssociate` 只依赖控制连接的发送（ASSOCIATE 应答）和 EOF，这里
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

    /// 结束控制连接（触发关联收尾）。
    func finish() {
        lock()
        eof = true
        let waiters = eofWaiters
        eofWaiters.removeAll()
        unlock()
        for waiter in waiters { waiter.resume() }
    }

    /// 等 ASSOCIATE 应答（真实握手由 handleSocks5 完成，这里直接进入
    /// UDP ASSOCIATE，所以控制连接上的第一帧就是 BND 应答）。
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
        // SO_RCVTIMEO 全 0 表示「不超时」，0.8s 这类亚秒超时必须拆成
        // tv_sec + tv_usec，否则等于永久阻塞。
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

    /// 构造客户端请求：RSV(2) | FRAG(1) | ATYP | ADDR | PORT | DATA。
    static func request(host: String, port: UInt16, payload: Data,
                        frag: UInt8 = 0) -> Data {
        var bytes: [UInt8] = [0, 0, frag]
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

    /// 解析回包：RSV(2) | FRAG(1) | ATYP | ADDR | PORT | DATA。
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
    var description: String { "超时" }
}

@main
struct LocalSocksUDPSelfTestMain {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0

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

    /// 系统解析一个 A 记录并返回网络序 IPv4。
    /// 自检替身对应生产注入的 `DnsProxy.resolveDirectIPv4`（同契约：网络序）。
    static func resolveIPv4(_ host: String) -> UInt32? {
        var hints = addrinfo(ai_flags: AI_ADDRCONFIG, ai_family: AF_INET,
                             ai_socktype: SOCK_DGRAM, ai_protocol: IPPROTO_UDP,
                             ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let head = result else {
            return nil
        }
        defer { freeaddrinfo(head) }
        var node: UnsafeMutablePointer<addrinfo>? = head
        while let current = node {
            if let sa = current.pointee.ai_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, current.pointee.ai_addrlen, &buf,
                               socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let text = String(cString: buf)
                    var addr = in_addr()
                    if text.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 {
                        return addr.s_addr
                    }
                }
            }
            node = current.pointee.ai_next
        }
        return nil
    }

    static func payload(_ size: Int) -> Data {
        Data((0..<size).map { UInt8(($0 &* 31 &+ 7) & 0xff) })
    }

    // MARK: DIRECT TCP 回环回归（DirectEgress.dial）

    static func directStream(host: String, port: UInt16) async throws -> ProxyStream {
        try await withCheckedThrowingContinuation { continuation in
            DirectEgress.dial(host: host, port: port, queue: .global()) { result in
                continuation.resume(with: result)
            }
        }
    }

    static func streamSend(_ stream: ProxyStream, _ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            stream.send(data) { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
    }

    static func streamReceive(_ stream: ProxyStream) async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            stream.receive(maximumLength: 65536) { data, _, error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: data) }
            }
        }
    }

    static func checkDirectTCP(label: String, host: String, port: UInt16) async {
        let stream: ProxyStream
        do {
            stream = try await withTimeout(10) {
                try await directStream(host: host, port: port)
            }
        } catch {
            check("DIRECT TCP \(label) 拨号", false, "\(error)")
            return
        }
        check("DIRECT TCP \(label) 拨号", true)
        let data = Data("tcp-loopback-\(label)".utf8)
        do {
            let echoed = try await withTimeout(10) { () -> Data? in
                defer { stream.cancel() }
                try await streamSend(stream, data)
                return try await streamReceive(stream)
            }
            check("DIRECT TCP \(label) 回显", echoed == data,
                  "回包 \(echoed?.count ?? -1)B ≠ 发送 \(data.count)B")
        } catch {
            stream.cancel()
            check("DIRECT TCP \(label) 回显", false, "\(error)")
        }
    }

    // MARK: 非回环回归（DirectEgress 绑物理网卡的原路径）

    /// 物理网卡 en0 的 IPv4 / 链路本地 IPv6（和既有 DirectEgress 真实路径一致）。
    static func physicalAddresses() -> (v4: String?, v6: String?) {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return (nil, nil) }
        defer { freeifaddrs(head) }
        var v4: String?
        var v6: String?
        var pointer: UnsafeMutablePointer<ifaddrs>? = first
        while let current = pointer {
            let interface = current.pointee
            pointer = interface.ifa_next
            guard String(cString: interface.ifa_name) == "en0",
                  let sa = interface.ifa_addr else { continue }
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if sa.pointee.sa_family == UInt8(AF_INET) {
                var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    $0.pointee.sin_addr
                }
                guard inet_ntop(AF_INET, &addr, &buf,
                                socklen_t(INET_ADDRSTRLEN)) != nil else { continue }
                let text = String(cString: buf)
                if text != "0.0.0.0" { v4 = text }
            } else if sa.pointee.sa_family == UInt8(AF_INET6) {
                var addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    $0.pointee.sin6_addr
                }
                guard inet_ntop(AF_INET6, &addr, &buf,
                                socklen_t(INET6_ADDRSTRLEN)) != nil else { continue }
                let text = String(cString: buf)
                if text.lowercased().hasPrefix("fe80:") { v6 = text }
            }
        }
        return (v4, v6)
    }

    /// DIRECT UDP 出口（DirectUDPTransport，真实数据面类）到非回环目标。
    static func checkDirectUDP(label: String, host: String, port: UInt16) {
        guard let transport = DirectUDPTransport(host: host, port: port) else {
            check("DIRECT UDP \(label) 建出口", false,
                  "DirectUDPTransport 创建失败（物理网卡绑定失败）")
            return
        }
        defer { transport.close() }
        let data = payload(64)
        if let error = transport.send(data, host: host, port: port) {
            check("DIRECT UDP \(label) 发送", false, "\(error)")
            return
        }
        var reply: Data?
        let done = DispatchSemaphore(value: 0)
        Thread {
            reply = transport.receive()?.payload
            done.signal()
        }.start()
        guard done.wait(timeout: .now() + 5) == .success else {
            check("DIRECT UDP \(label) 回显", false, "5s 无回包")
            return
        }
        check("DIRECT UDP \(label) 回显", reply == data,
              "回包 \(reply?.count ?? -1)B ≠ 发送 \(data.count)B")
    }

    // MARK: SOCKS5 UDP 用例（客户端 socket 是阻塞的，回调在同步上下文里完成）

    static func checkRoundTrip(client: SocksUDPClient, label: String, target: String,
                               port: UInt16, expectedATYP: UInt8,
                               expectedAddress: String, size: Int) {
        let data = payload(size)
        let datagram = UDPDatagram.request(host: target, port: port, payload: data)
        guard client.send(datagram) else {
            check("\(label) \(size)B 发送", false, "sendto 中继失败")
            return
        }
        guard let response = client.receive(timeout: 3.0) else {
            check("\(label) \(size)B 回程", false, "3s 内没有回包")
            return
        }
        guard let parsed = UDPDatagram.response(response) else {
            check("\(label) \(size)B 回包格式", false,
                  "不是合法 SOCKS5 UDP 响应："
                      + response.prefix(24).map { String(format: "%02x", $0) }.joined())
            return
        }
        check("\(label) \(size)B 回程地址",
              parsed.atyp == expectedATYP && parsed.host == expectedAddress
                  && parsed.port == port,
              "回包 ATYP=\(parsed.atyp) \(parsed.host):\(parsed.port)，"
                  + "期望 ATYP=\(expectedATYP) \(expectedAddress):\(port)")
        check("\(label) \(size)B 载荷逐字节一致", parsed.payload == data,
              "回包 \(parsed.payload.count)B")
    }

    static func checkDropped(client: SocksUDPClient, name: String, datagram: Data) {
        guard client.send(datagram) else {
            check(name, false, "sendto 中继失败")
            return
        }
        if let response = client.receive(timeout: 0.8) {
            check(name, false, "非法报文收到了回包："
                  + response.prefix(24).map { String(format: "%02x", $0) }.joined())
        } else {
            check(name, true)
        }
    }

    static func main() async {
        let args = CommandLine.arguments
        guard args.count == 5 || args.count == 9,
              let udp4 = UInt16(args[1]), let udp6 = UInt16(args[2]),
              let tcp4 = UInt16(args[3]), let tcp6 = UInt16(args[4]) else {
            print("用法: local-socks-udp-selftest <udp4端口> <udp6端口> <tcp4端口> <tcp6端口>"
                  + " [<物理网卡udp4> <物理网卡udp6> <物理网卡tcp4> <物理网卡tcp6>]")
            exit(2)
        }

        // ── 1. DIRECT TCP 回环（127.0.0.1 / ::1）：DirectEgress 回环回归 ──
        await checkDirectTCP(label: "127.0.0.1", host: "127.0.0.1", port: tcp4)
        await checkDirectTCP(label: "::1", host: "::1", port: tcp6)

        // ── 1b. 非回环回归：物理网卡（en0 IPv4 + 链路本地 IPv6）路径 ──
        // 改回环逻辑不能破坏「直连出口绑物理网卡」的原路径，这里用真实
        // en0 地址跑一遍 DirectEgress TCP / DirectUDPTransport。
        if args.count == 9,
           let physicalUDP4 = UInt16(args[5]), let physicalUDP6 = UInt16(args[6]),
           let physicalTCP4 = UInt16(args[7]), let physicalTCP6 = UInt16(args[8]) {
            PhysicalPath.shared.start()
            let (v4, v6) = physicalAddresses()
            if let v4, let v6 {
                print("  物理网卡 en0 IPv4=\(v4) IPv6=\(v6)")
                await checkDirectTCP(label: "en0 \(v4)", host: v4, port: physicalTCP4)
                await checkDirectTCP(label: "en0 \(v6)", host: v6, port: physicalTCP6)
                checkDirectUDP(label: "en0 \(v4)", host: v4, port: physicalUDP4)
                checkDirectUDP(label: "en0 \(v6)", host: v6, port: physicalUDP6)
            } else {
                check("非回环回归（en0 IPv4 + 链路本地 IPv6）", false,
                      "没有找到 en0 地址，无法验证物理网卡路径")
            }
        } else {
            print("SKIP 非回环回归：脚本没有提供物理网卡 echo 端口（本机没有 en0 地址）")
        }

        // ── 2. 真实 SOCKS5 UDP ASSOCIATE 运行路径 ──
        let server = LocalProxyServer.shared
        server.configure(ruleEngine: nil, uaRules: nil,
                         resolveDirect: { host in resolveIPv4(host) })
        let control = MockControlStream()
        let association = Task { () -> String? in
            do {
                try await server.handleUDPAssociate(control)
                return nil
            } catch {
                return error.localizedDescription
            }
        }
        guard let reply = await control.waitForSentData(timeout: 3), reply.count == 10 else {
            check("UDP ASSOCIATE 收到 BND 应答", false, "3s 内没有应答")
            exit(1)
        }
        let relayPort = UInt16(reply[8]) << 8 | UInt16(reply[9])
        check("UDP ASSOCIATE 应答 BND.ADDR=127.0.0.1",
              reply[0] == 5 && reply[1] == 0 && reply[3] == 0x01
                  && [UInt8](reply[4..<8]) == [127, 0, 0, 1],
              "应答 \(reply.map { String(format: "%02x", $0) }.joined())")
        guard let client = SocksUDPClient(relayPort: relayPort) else {
            check("创建 UDP 客户端", false)
            exit(1)
        }
        print("  SOCKS5 UDP 中继端口 127.0.0.1:\(relayPort)")

        // IPv4 / 域名（localhost → 127.0.0.1）/ IPv6 三种目标，三种载荷长度。
        let cases: [(label: String, target: String, port: UInt16,
                     atyp: UInt8, address: String)] = [
            ("IPv4 127.0.0.1", "127.0.0.1", udp4, 0x01, "127.0.0.1"),
            ("域名 localhost", "localhost", udp4, 0x01, "127.0.0.1"),
            ("IPv6 ::1", "::1", udp6, 0x04, "::1"),
        ]
        for size in [32, 1200, 8192] {
            for item in cases {
                checkRoundTrip(client: client, label: item.label,
                               target: item.target, port: item.port,
                               expectedATYP: item.atyp, expectedAddress: item.address,
                               size: size)
            }
        }

        // ── 3. 负向：非法报文丢弃且不崩溃 ──
        checkDropped(client: client, name: "FRAG≠0 丢弃",
                     datagram: UDPDatagram.request(host: "127.0.0.1", port: udp4,
                                                   payload: Data("frag".utf8), frag: 1))
        checkDropped(client: client, name: "未知 ATYP 丢弃",
                     datagram: Data([0, 0, 0, 0x02, 1, 2, 3, 4, 0, 80, 0xaa]))
        checkDropped(client: client, name: "长度不足的 IPv4 头丢弃",
                     datagram: Data([0, 0, 0, 0x01, 127, 0]))
        checkDropped(client: client, name: "长度不足的 IPv6 头丢弃",
                     datagram: Data([0, 0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0, 0]))
        checkDropped(client: client, name: "不足 4 字节的残缺报文丢弃",
                     datagram: Data([0, 0]))
        checkDropped(client: client, name: "域名长度越界丢弃",
                     datagram: Data([0, 0, 0, 0x03, 200, 0x61, 0x62, 0, 80]))

        // 负向报文之后关联仍然可用（没有把接收线程打崩）。
        checkRoundTrip(client: client, label: "负向用例后 IPv4 仍可用",
                       target: "127.0.0.1", port: udp4, expectedATYP: 0x01,
                       expectedAddress: "127.0.0.1", size: 64)

        // ── 4. 控制连接关闭 = 关联结束 ──
        control.finish()
        do {
            let associationError = try await withTimeout(5) { await association.value }
            check("关联随控制连接结束", true)
            if let associationError {
                check("UDP ASSOCIATE 运行无异常", false, associationError)
            } else {
                check("UDP ASSOCIATE 运行无异常", true)
            }
        } catch {
            check("关联随控制连接结束", false, "5s 内 handleUDPAssociate 没有返回：\(error)")
        }

        // ── 5. proxyFirst + L3 目标的失败语义（产品决定，见 ARCHITECTURE）──
        //
        // 命中 REJECT 或「目标归属隧道引擎（wg/ts/zt/et/openvpn/masque-L3）」
        // 时，本地 HTTP/SOCKS 代理必须明确回 403/REP=0x02，不能伪装成 502
        // 让客户端重试，也不能偷偷改走直连（那会绕过用户规则）。
        // 其它失败（badRequest/noDialer/拨号失败）才是 502/0x04。
        check("REJECT → HTTP 403",
              LocalProxyServer.httpStatus(for: LocalProxyError.rejected) == "403 Forbidden",
              LocalProxyServer.httpStatus(for: LocalProxyError.rejected))
        check("L3 隧道目标 → HTTP 403",
              LocalProxyServer.httpStatus(for: LocalProxyError.needsTunnel) == "403 Forbidden",
              LocalProxyServer.httpStatus(for: LocalProxyError.needsTunnel))
        check("REJECT → SOCKS5 REP=0x02",
              LocalProxyServer.socks5Reply(for: LocalProxyError.rejected) == 0x02,
              "\(LocalProxyServer.socks5Reply(for: LocalProxyError.rejected))")
        check("L3 隧道目标 → SOCKS5 REP=0x02",
              LocalProxyServer.socks5Reply(for: LocalProxyError.needsTunnel) == 0x02,
              "\(LocalProxyServer.socks5Reply(for: LocalProxyError.needsTunnel))")
        check("拨号失败 → HTTP 502",
              LocalProxyServer.httpStatus(for: DialerError.transport("boom")) == "502 Bad Gateway",
              LocalProxyServer.httpStatus(for: DialerError.transport("boom")))
        check("拨号失败 → SOCKS5 REP=0x04",
              LocalProxyServer.socks5Reply(for: DialerError.transport("boom")) == 0x04,
              "\(LocalProxyServer.socks5Reply(for: DialerError.transport("boom")))")

        print("通过 \(passed) 项，失败 \(failed) 项")
        if failed == 0 {
            print("PASS 本地 SOCKS5 UDP ATYP/域名/IPv6 自检全部通过")
            exit(0)
        }
        print("FAIL 本地 SOCKS5 UDP 自检有 \(failed) 项失败")
        exit(1)
    }
}
