import Foundation
import Network
import NetworkExtension
import Darwin

/// 单 utun 架构下 IPv6 DIRECT 的端到端自检。
///
/// 不启动 VPN、不碰系统路由：用 `NEPacketTunnelFlow` 的替身充当 utun，
/// 用真实 IPv6 包驱动**真实的** `PacketDispatcher` → `StreamProxyEngine`
/// （hev）→ `DirectEgress` 链路，目标本机物理网卡上的 IPv6 链路本地地址
/// 上起的 TCP/UDP echo 服务。
///
/// 覆盖的缺陷：`.direct` 分支曾经把包原样 `writePackets` 写回 flow，
/// 内核不会转发 → IPv6 直连流量丢失。旧实现下本自检会先收到自己发出的
/// SYN（而被测端等不到 SYN-ACK），TCP 回显不可能通过。
@main
struct IPv6DirectSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    // MARK: - utun 替身

    final class MockFlow: NEPacketTunnelFlow, @unchecked Sendable {
        private let lock = NSLock()
        private var pending: [Data] = []
        private var waiting: (([Data], [NSNumber]) -> Void)?
        private var written: [(packet: Data, af: NSNumber)] = []

        override func readPackets(completionHandler:
                                  @escaping ([Data], [NSNumber]) -> Void) {
            lock.lock()
            if !pending.isEmpty {
                let batch = pending
                pending = []
                lock.unlock()
                completionHandler(batch, batch.map { _ in NSNumber(value: AF_INET6) })
                return
            }
            waiting = completionHandler
            lock.unlock()
        }

        override func writePackets(_ packets: [Data],
                                   withProtocols protocols: [NSNumber]) -> Bool {
            guard !packets.isEmpty, !protocols.isEmpty else { return false }
            lock.lock()
            for (i, packet) in packets.enumerated() {
                written.append((packet, protocols[min(i, protocols.count - 1)]))
            }
            lock.unlock()
            return true
        }

        /// OS → 隧道：投递一个入站包
        func feed(_ packet: Data) {
            lock.lock()
            if let waiting {
                self.waiting = nil
                lock.unlock()
                waiting([packet], [NSNumber(value: AF_INET6)])
            } else {
                pending.append(packet)
                lock.unlock()
            }
        }

        func writtenPackets(since index: Int) -> ([(packet: Data, af: NSNumber)], Int) {
            lock.lock(); defer { lock.unlock() }
            return (Array(written.dropFirst(index)), written.count)
        }
    }

    // MARK: - IPv6 包构造/解析

    enum Pkt {
        static func ipv6(src: [UInt8], dst: [UInt8], nextHeader: UInt8,
                         payload: Data) -> Data {
            var ip = Data([0x60, 0x00, 0x00, 0x00])
            let len = UInt16(payload.count)
            ip.append(contentsOf: [UInt8(len >> 8), UInt8(len & 0xff)])
            ip.append(contentsOf: [nextHeader, 64])
            ip.append(contentsOf: src)
            ip.append(contentsOf: dst)
            ip.append(payload)
            return ip
        }

        static func checksum(pseudo: [UInt8], payload: [UInt8]) -> UInt16 {
            var bytes = pseudo + payload
            if bytes.count % 2 == 1 { bytes.append(0) }
            var sum: UInt32 = 0
            var i = 0
            while i < bytes.count {
                sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
                i += 2
            }
            while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
            return ~UInt16(sum & 0xffff)
        }

        static func pseudo(src: [UInt8], dst: [UInt8], length: UInt16,
                           nextHeader: UInt8) -> [UInt8] {
            src + dst + [0, 0, UInt8(length >> 8), UInt8(length & 0xff),
                         0, 0, 0, nextHeader]
        }

        static func tcp(src: [UInt8], dst: [UInt8], sport: UInt16, dport: UInt16,
                        seq: UInt32, ack: UInt32, flags: UInt8,
                        payload: Data = Data()) -> Data {
            var tcp = Data()
            tcp.append(contentsOf: [UInt8(sport >> 8), UInt8(sport & 0xff)])
            tcp.append(contentsOf: [UInt8(dport >> 8), UInt8(dport & 0xff)])
            tcp.append(contentsOf: [UInt8(seq >> 24), UInt8((seq >> 16) & 0xff),
                                    UInt8((seq >> 8) & 0xff), UInt8(seq & 0xff)])
            tcp.append(contentsOf: [UInt8(ack >> 24), UInt8((ack >> 16) & 0xff),
                                    UInt8((ack >> 8) & 0xff), UInt8(ack & 0xff)])
            tcp.append(0x50)                       // data offset 5（无选项）
            tcp.append(flags)
            tcp.append(contentsOf: [0xff, 0xff, 0, 0, 0, 0])   // window/checksum/urgent
            tcp.append(payload)
            let c = checksum(pseudo: pseudo(src: src, dst: dst,
                                            length: UInt16(tcp.count), nextHeader: 6),
                             payload: Array(tcp))
            tcp[16] = UInt8(c >> 8)
            tcp[17] = UInt8(c & 0xff)
            return ipv6(src: src, dst: dst, nextHeader: 6, payload: tcp)
        }

        static func udp(src: [UInt8], dst: [UInt8], sport: UInt16, dport: UInt16,
                        payload: Data) -> Data {
            var udp = Data()
            udp.append(contentsOf: [UInt8(sport >> 8), UInt8(sport & 0xff)])
            udp.append(contentsOf: [UInt8(dport >> 8), UInt8(dport & 0xff)])
            let len = UInt16(8 + payload.count)
            udp.append(contentsOf: [UInt8(len >> 8), UInt8(len & 0xff), 0, 0])
            udp.append(payload)
            let c = checksum(pseudo: pseudo(src: src, dst: dst,
                                            length: UInt16(udp.count), nextHeader: 17),
                             payload: Array(udp))
            udp[6] = UInt8(c >> 8)
            udp[7] = UInt8(c & 0xff)
            return ipv6(src: src, dst: dst, nextHeader: 17, payload: udp)
        }

        struct TCPFields {
            let source: [UInt8]
            let destination: [UInt8]
            let sourcePort: UInt16
            let destinationPort: UInt16
            let seq: UInt32
            let ack: UInt32
            let flags: UInt8
            let payload: Data
        }

        static func parseTCP(_ packet: Data) -> TCPFields? {
            guard packet.count >= 60, (packet[0] >> 4) == 6, packet[6] == 6 else {
                return nil
            }
            let offset = 40 + Int(packet[52] >> 4) * 4
            guard offset >= 40, packet.count >= offset else { return nil }
            func be32(_ o: Int) -> UInt32 {
                UInt32(packet[o]) << 24 | UInt32(packet[o + 1]) << 16
                    | UInt32(packet[o + 2]) << 8 | UInt32(packet[o + 3])
            }
            return TCPFields(
                source: Array(packet[8..<24]), destination: Array(packet[24..<40]),
                sourcePort: UInt16(packet[40]) << 8 | UInt16(packet[41]),
                destinationPort: UInt16(packet[42]) << 8 | UInt16(packet[43]),
                seq: be32(44), ack: be32(48),
                flags: packet[53], payload: Data(packet[offset...]))
        }
    }

    // MARK: - IPv4 包构造/解析（DIRECT 回归用）

    enum Pkt4 {
        static func ipv4(src: [UInt8], dst: [UInt8], proto: UInt8,
                         payload: Data) -> Data {
            var ip = Data([0x45, 0x00])
            let total = UInt16(20 + payload.count)
            ip.append(contentsOf: [UInt8(total >> 8), UInt8(total & 0xff)])
            ip.append(contentsOf: [0, 0, 0, 0, 64, proto, 0, 0])
            ip.append(contentsOf: src)
            ip.append(contentsOf: dst)
            var sum: UInt32 = 0
            for i in stride(from: 0, to: 20, by: 2) {
                sum += UInt32(ip[i]) << 8 | UInt32(ip[i + 1])
            }
            while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
            let c = UInt16(~sum & 0xffff)
            ip[10] = UInt8(c >> 8)
            ip[11] = UInt8(c & 0xff)
            ip.append(payload)
            return ip
        }

        static func checksum(src: [UInt8], dst: [UInt8], proto: UInt8,
                             payload: [UInt8]) -> UInt16 {
            var bytes = src + dst + [0, proto, UInt8(payload.count >> 8),
                                     UInt8(payload.count & 0xff)] + payload
            if bytes.count % 2 == 1 { bytes.append(0) }
            var sum: UInt32 = 0
            var i = 0
            while i < bytes.count {
                sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
                i += 2
            }
            while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
            return ~UInt16(sum & 0xffff)
        }

        static func tcp(src: [UInt8], dst: [UInt8], sport: UInt16, dport: UInt16,
                        seq: UInt32, ack: UInt32, flags: UInt8,
                        payload: Data = Data()) -> Data {
            var tcp = Data()
            tcp.append(contentsOf: [UInt8(sport >> 8), UInt8(sport & 0xff)])
            tcp.append(contentsOf: [UInt8(dport >> 8), UInt8(dport & 0xff)])
            tcp.append(contentsOf: [UInt8(seq >> 24), UInt8((seq >> 16) & 0xff),
                                    UInt8((seq >> 8) & 0xff), UInt8(seq & 0xff)])
            tcp.append(contentsOf: [UInt8(ack >> 24), UInt8((ack >> 16) & 0xff),
                                    UInt8((ack >> 8) & 0xff), UInt8(ack & 0xff)])
            tcp.append(0x50)
            tcp.append(flags)
            tcp.append(contentsOf: [0xff, 0xff, 0, 0, 0, 0])
            tcp.append(payload)
            let c = checksum(src: src, dst: dst, proto: 6, payload: Array(tcp))
            tcp[16] = UInt8(c >> 8)
            tcp[17] = UInt8(c & 0xff)
            return ipv4(src: src, dst: dst, proto: 6, payload: tcp)
        }

        static func udp(src: [UInt8], dst: [UInt8], sport: UInt16, dport: UInt16,
                        payload: Data) -> Data {
            var udp = Data()
            udp.append(contentsOf: [UInt8(sport >> 8), UInt8(sport & 0xff)])
            udp.append(contentsOf: [UInt8(dport >> 8), UInt8(dport & 0xff)])
            let len = UInt16(8 + payload.count)
            udp.append(contentsOf: [UInt8(len >> 8), UInt8(len & 0xff), 0, 0])
            udp.append(payload)
            let c = checksum(src: src, dst: dst, proto: 17, payload: Array(udp))
            udp[6] = UInt8(c >> 8)
            udp[7] = UInt8(c & 0xff)
            return ipv4(src: src, dst: dst, proto: 17, payload: udp)
        }

        struct TCPFields {
            let source: [UInt8]
            let destination: [UInt8]
            let sourcePort: UInt16
            let destinationPort: UInt16
            let seq: UInt32
            let ack: UInt32
            let flags: UInt8
            let payload: Data
        }

        static func parseTCP(_ packet: Data) -> TCPFields? {
            guard packet.count >= 40, (packet[0] >> 4) == 4, packet[9] == 6 else {
                return nil
            }
            let ihl = Int(packet[0] & 0x0f) * 4
            let offset = ihl + Int(packet[ihl + 12] >> 4) * 4
            guard ihl >= 20, packet.count >= offset else { return nil }
            func be32(_ o: Int) -> UInt32 {
                UInt32(packet[o]) << 24 | UInt32(packet[o + 1]) << 16
                    | UInt32(packet[o + 2]) << 8 | UInt32(packet[o + 3])
            }
            return TCPFields(
                source: Array(packet[12..<16]), destination: Array(packet[16..<20]),
                sourcePort: UInt16(packet[ihl]) << 8 | UInt16(packet[ihl + 1]),
                destinationPort: UInt16(packet[ihl + 2]) << 8 | UInt16(packet[ihl + 3]),
                seq: be32(ihl + 4), ack: be32(ihl + 8),
                flags: packet[ihl + 13], payload: Data(packet[offset...]))
        }
    }

    /// 物理网卡的 IPv4 地址（DIRECT 回归用；本机没有全局 IPv6 时，
    /// IPv4 回显可以完整走同一条 DirectEgress/DirectUDPTransport 链路）。
    static func interfaceIPv4(named preferred: String) -> (name: String, address: String)? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return nil }
        defer { freeifaddrs(head) }
        var fallback: (String, String)?
        var p = head
        while let q = p {
            let ifa = q.pointee
            defer { p = q.pointee.ifa_next }
            guard let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else {
                continue
            }
            let name = String(cString: ifa.ifa_name)
            guard name.hasPrefix("en") else { continue }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { s4 in
                var addr = s4.pointee.sin_addr
                inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
            }
            let text = String(cString: buf)
            guard !text.isEmpty, text != "0.0.0.0" else { continue }
            if name == preferred { return (name, text) }
            if fallback == nil { fallback = (name, text) }
        }
        return fallback
    }

    // MARK: - IPv4 echo 服务端

    final class EchoServer4 {
        let fd: Int32
        let port: UInt16
        private let thread: Thread

        init?(address: String, tcp: Bool) {
            let type = tcp ? SOCK_STREAM : SOCK_DGRAM
            let fd = socket(AF_INET, type, 0)
            guard fd >= 0 else { return nil }
            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes,
                       socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            guard address.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1
            else { Darwin.close(fd); return nil }
            let rc = withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard rc == 0 else { Darwin.close(fd); return nil }
            if tcp { guard listen(fd, 16) == 0 else { Darwin.close(fd); return nil } }
            var bound = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &bound) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(fd, $0, &len)
                }
            }
            self.fd = fd
            self.port = UInt16(bigEndian: bound.sin_port)
            self.thread = Thread { EchoServer.serve(fd: fd, tcp: tcp) }
            thread.start()
        }
    }

    // MARK: - 物理网卡上的 IPv6 链路本地地址

    static func interfaceLinkLocal() -> (name: String, address: String)? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return nil }
        defer { freeifaddrs(head) }
        var fallback: (String, String)?
        var p = head
        while let q = p {
            let ifa = q.pointee
            defer { p = q.pointee.ifa_next }
            guard let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET6) else {
                continue
            }
            let name = String(cString: ifa.ifa_name)
            guard name == "en0" || name.hasPrefix("en") else { continue }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { s6 in
                var addr = s6.pointee.sin6_addr
                inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            }
            let text = String(cString: buf)
            guard text.lowercased().hasPrefix("fe80:") else { continue }
            if name == "en0" { return (name, text) }
            if fallback == nil { fallback = (name, text) }
        }
        return fallback
    }

    // MARK: - echo 服务端

    final class EchoServer {
        let fd: Int32
        let port: UInt16
        let tcp: Bool
        private let thread: Thread

        init?(address: String, scope: UInt32, tcp: Bool) {
            self.tcp = tcp
            let family = AF_INET6
            let type = tcp ? SOCK_STREAM : SOCK_DGRAM
            let fd = socket(family, type, 0)
            guard fd >= 0 else { return nil }
            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes,
                       socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in6()
            addr.sin6_family = sa_family_t(AF_INET6)
            addr.sin6_scope_id = scope
            guard address.withCString({ inet_pton(AF_INET6, $0, &addr.sin6_addr) }) == 1
            else { Darwin.close(fd); return nil }
            // 端口 0：由内核分配，避免并发跑自检时端口冲突
            addr.sin6_port = 0
            let rc = withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard rc == 0 else { Darwin.close(fd); return nil }
            if tcp { guard listen(fd, 16) == 0 else { Darwin.close(fd); return nil } }
            var bound = sockaddr_in6()
            var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
            _ = withUnsafeMutablePointer(to: &bound) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(fd, $0, &len)
                }
            }
            self.fd = fd
            self.port = UInt16(bigEndian: bound.sin6_port)
            self.thread = Thread { Self.serve(fd: fd, tcp: tcp) }
            thread.start()
        }

        static func serve(fd: Int32, tcp: Bool) {
            if tcp {
                while true {
                    let client = accept(fd, nil, nil)
                    guard client >= 0 else { return }
                    Thread.detachNewThread { echo(client) }
                }
            } else {
                var buf = [UInt8](repeating: 0, count: 65536)
                while true {
                    var from = sockaddr_in6()
                    var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
                    let n = withUnsafeMutablePointer(to: &from) { p in
                        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            recvfrom(fd, &buf, buf.count, 0, $0, &len)
                        }
                    }
                    guard n > 0 else { continue }
                    _ = withUnsafePointer(to: &from) { p in
                        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            sendto(fd, buf, n, 0, $0, len)
                        }
                    }
                }
            }
        }

        private static func echo(_ client: Int32) {
            var buf = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = recv(client, &buf, buf.count, 0)
                guard n > 0 else { break }
                var off = 0
                while off < n {
                    let sent = send(client, buf.withUnsafeBufferPointer {
                        $0.baseAddress!.advanced(by: off)
                    }, n - off, 0)
                    guard sent > 0 else { return }
                    off += sent
                }
            }
            Darwin.close(client)
        }

        func close() { Darwin.close(fd) }
    }

    // MARK: - 等待回程包

    static func waitForWritten(_ flow: MockFlow, since index: Int,
                               timeout: TimeInterval,
                               where match: (Data) -> Bool) -> (Data, Int)? {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let (packets, count) = flow.writtenPackets(since: index)
            for packet in packets where match(packet.packet) {
                return (packet.packet, count)
            }
            usleep(10_000)
        }
        return nil
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== IPv6 DIRECT 端到端自检 ===")

        guard let iface = interfaceLinkLocal() else {
            print("FAIL 找不到物理网卡的 IPv6 链路本地地址")
            exit(1)
        }
        print("  物理网卡 \(iface.name) 链路本地 \(iface.address)")
        PhysicalPath.shared.start()
        guard let physical = PhysicalPath.shared.interface else {
            print("FAIL PhysicalPath 未就绪")
            exit(1)
        }
        print("  PhysicalPath 就绪 \(physical.name)")

        guard let target = IPv6Prefix.parseIP(iface.address) else {
            print("FAIL 地址解析"); exit(1)
        }
        let scope = if_nametoindex(iface.name)

        guard let tcpEcho = EchoServer(address: iface.address, scope: scope, tcp: true),
              let udpEcho = EchoServer(address: iface.address, scope: scope, tcp: false)
        else {
            print("FAIL echo 服务端启动"); exit(1)
        }
        print("  TCP echo :\(tcpEcho.port)  UDP echo :\(udpEcho.port)")

        // 本机真实隧道也在用同一段 hev SOCKS 端口（12001 起）：先找空闲端口设游标，避免 bind 撞车。
        for candidate in UInt16(12001)...UInt16(12900) {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = candidate.bigEndian
            _ = inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)
            let rc = withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            Darwin.close(fd)
            if rc == 0 {
                StreamProxyEngine.portCursor = candidate - 1
                break
            }
        }

        // 真实分类器 + 真实流式引擎
        let flow = MockFlow()
        let dispatcher = PacketDispatcher(flow: flow)
        let engine = StreamProxyEngine(name: "__stream__")
        dispatcher.register([engine])
        dispatcher.setDirectEngine(engine)
        dispatcher.setDefaultOutbound(.direct)

        let started = DispatchSemaphore(value: 0)
        dispatcher.start(configs: ["__stream__": [:]]) { error in
            if let error { print("FAIL 启动：\(error)") }
            started.signal()
        }
        guard started.wait(timeout: .now() + 5) == .success else {
            print("FAIL 启动超时"); exit(1)
        }
        // hev 的 SOCKS 监听在 start 后约 0.3 秒才 accept；等它稳定。
        Thread.sleep(forTimeInterval: 1.2)

        // ── IPv6 TCP：dispatcher → hev → SOCKS → DirectEgress → echo ──
        let client: [UInt8] = [0xfc, 0x00, 0, 0, 0, 0, 0, 0,
                               0, 0, 0, 0, 0, 0, 0, 1]
        let clientPort: UInt16 = 40401
        var written = flow.writtenPackets(since: 0).1

        let syn = Pkt.tcp(src: client, dst: target, sport: clientPort,
                          dport: tcpEcho.port, seq: 1000, ack: 0, flags: 0x02)
        flow.feed(syn)

        guard let (synackPacket, afterSyn) = waitForWritten(
            flow, since: written, timeout: 8,
            where: { p in
                guard let t = Pkt.parseTCP(p) else { return false }
                return t.flags & 0x12 == 0x12 && t.destination == client
                    && t.source == target && t.sourcePort == tcpEcho.port
            }) else {
            print("FAIL 没有收到 SYN-ACK（DIRECT 包可能被写回 flow 而不是拨号）")
            let (packets, _) = flow.writtenPackets(since: 0)
            print("  回程包数 \(packets.count)")
            exit(1)
        }
        written = afterSyn
        guard let synack = Pkt.parseTCP(synackPacket) else {
            print("FAIL SYN-ACK 解析"); exit(1)
        }
        check("收到目标 SYN-ACK（hev→SOCKS→DirectEgress 已拨通）", true)
        // 旧实现会把原始 SYN 写回 flow：必须确认没有发生。
        let (earlier, _) = flow.writtenPackets(since: 0)
        check("原始 SYN 没有被写回 flow",
              !earlier.contains { $0.packet == syn })

        let ack = Pkt.tcp(src: client, dst: target, sport: clientPort,
                          dport: tcpEcho.port, seq: 1001, ack: synack.seq &+ 1,
                          flags: 0x10)
        flow.feed(ack)

        let payload = Data("ipv6-direct-tcp-echo-\(String(repeating: "x", count: 40))".utf8)
        let dataPacket = Pkt.tcp(src: client, dst: target, sport: clientPort,
                                 dport: tcpEcho.port, seq: 1001,
                                 ack: synack.seq &+ 1, flags: 0x18, payload: payload)
        flow.feed(dataPacket)

        guard let (echoPacket, afterEcho) = waitForWritten(
            flow, since: written, timeout: 8,
            where: { p in
                guard let t = Pkt.parseTCP(p), !t.payload.isEmpty else { return false }
                return t.source == target && t.destination == client
                    && t.destinationPort == clientPort
            }) else {
            print("FAIL TCP 回显超时"); exit(1)
        }
        written = afterEcho
        let echoed = Pkt.parseTCP(echoPacket)?.payload ?? Data()
        check("TCP 回显内容一致（\(payload.count)B）", echoed == payload)

        // 回一个 ACK 让 hev 侧干净收尾（也验证确认号递增）
        if let fields = Pkt.parseTCP(echoPacket) {
            let fin = Pkt.tcp(src: client, dst: target, sport: clientPort,
                              dport: tcpEcho.port, seq: 1001 &+ UInt32(payload.count),
                              ack: fields.seq &+ UInt32(fields.payload.count),
                              flags: 0x10)
            flow.feed(fin)
        }

        // ── IPv6 UDP：dispatcher → UDPPacket(v6) → DirectUDPTransport → echo ──
        let udpPort: UInt16 = 40402
        let udpPayload = Data("ipv6-direct-udp-echo".utf8)
        let request = Pkt.udp(src: client, dst: target, sport: udpPort,
                              dport: udpEcho.port, payload: udpPayload)
        flow.feed(request)

        guard let (reply, _) = waitForWritten(
            flow, since: written, timeout: 8,
            where: { p in
                guard let u = UDPPacket.parse(p) else { return false }
                return u.isIPv6 && u.source == target
                    && u.destination == client
                    && u.sourcePort == udpEcho.port
                    && u.destinationPort == udpPort
            }) else {
            print("FAIL UDP 回显超时"); exit(1)
        }
        if let parsed = UDPPacket.parse(reply) {
            check("UDP 回显内容一致", parsed.payload == udpPayload)
            check("UDP 回程校验和正确", UDPPacket.verifyChecksums(reply))
        }

        // ── IPv4 回归：同一引擎、同一条 DIRECT 出口 ──
        // v4 目标用本机物理网卡的 IPv4 地址；走的仍是实际生产路径
        // （IPv4 分支 → DirectEgress / DirectUDPTransport，socket 绑物理网卡）。
        guard let iface4 = interfaceIPv4(named: iface.name),
              let tcpEcho4 = EchoServer4(address: iface4.address, tcp: true),
              let udpEcho4 = EchoServer4(address: iface4.address, tcp: false)
        else {
            print("FAIL IPv4 回归环境准备失败"); exit(1)
        }
        print("  IPv4 \(iface4.name) \(iface4.address) "
              + "TCP echo :\(tcpEcho4.port) UDP echo :\(udpEcho4.port)")
        let target4 = iface4.address.split(separator: ".").compactMap { UInt8($0) }
        guard target4.count == 4 else { print("FAIL IPv4 地址解析"); exit(1) }
        let client4: [UInt8] = [198, 19, 0, 1]
        let clientPort4: UInt16 = 40403
        written = flow.writtenPackets(since: 0).1

        let syn4 = Pkt4.tcp(src: client4, dst: target4,
                            sport: clientPort4, dport: tcpEcho4.port,
                            seq: 2000, ack: 0, flags: 0x02)
        flow.feed(syn4)
        guard let (synack4Packet, afterSyn4) = waitForWritten(
            flow, since: written, timeout: 8,
            where: { p in
                guard let t = Pkt4.parseTCP(p) else { return false }
                return t.flags & 0x12 == 0x12 && t.destination == client4
                    && t.sourcePort == tcpEcho4.port
            }) else {
            print("FAIL IPv4 直连没有收到 SYN-ACK（回归）"); exit(1)
        }
        written = afterSyn4
        let synack4 = Pkt4.parseTCP(synack4Packet)!
        check("IPv4 DIRECT 收到 SYN-ACK（无回归）", true)
        flow.feed(Pkt4.tcp(src: client4, dst: target4,
                           sport: clientPort4, dport: tcpEcho4.port,
                           seq: 2001, ack: synack4.seq &+ 1, flags: 0x10))
        let payload4 = Data("ipv4-direct-tcp-echo".utf8)
        flow.feed(Pkt4.tcp(src: client4, dst: target4,
                           sport: clientPort4, dport: tcpEcho4.port,
                           seq: 2001, ack: synack4.seq &+ 1, flags: 0x18,
                           payload: payload4))
        guard let (echo4Packet, _) = waitForWritten(
            flow, since: written, timeout: 8,
            where: { p in
                guard let t = Pkt4.parseTCP(p), !t.payload.isEmpty else { return false }
                return t.destination == client4 && t.destinationPort == clientPort4
            }) else {
            print("FAIL IPv4 TCP 回显超时（回归）"); exit(1)
        }
        check("IPv4 DIRECT TCP 回显一致",
              Pkt4.parseTCP(echo4Packet)?.payload == payload4)

        let udpPayload4 = Data("ipv4-direct-udp-echo".utf8)
        flow.feed(Pkt4.udp(src: client4, dst: target4,
                           sport: 40404, dport: udpEcho4.port, payload: udpPayload4))
        guard let (reply4, _) = waitForWritten(
            flow, since: flow.writtenPackets(since: 0).1, timeout: 8,
            where: { p in
                guard let u = UDPPacket.parse(p) else { return false }
                return !u.isIPv6 && u.sourcePort == udpEcho4.port
                    && u.destination == client4 && u.destinationPort == 40404
            }) else {
            print("FAIL IPv4 UDP 回显超时（回归）"); exit(1)
        }
        check("IPv4 DIRECT UDP 回显一致",
              UDPPacket.parse(reply4)?.payload == udpPayload4)
        check("IPv4 UDP 回程校验和正确", UDPPacket.verifyChecksums(reply4))

        dispatcher.stop()
        Thread.sleep(forTimeInterval: 0.2)

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
