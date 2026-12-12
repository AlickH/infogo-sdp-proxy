import Darwin
import Foundation

/// `TunnelNetstack` 独立自检：双栈内存互联 + 本机回环 echo 服务。
/// 覆盖 TCP 主动拨号、被动建连本地转发、双向 UDP 会话与空闲回收、
/// ICMP Echo 应答与 `ping`、以及 `allowInbound=false` 时的拒绝行为。

private nonisolated(unsafe) var passed = 0
private nonisolated(unsafe) var failed = 0

private func check(_ cond: Bool, _ msg: String) {
    cond ? (passed += 1, print("  [PASS] \(msg)")) : (failed += 1, print("  [FAIL] \(msg)"))
}

private func be32(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) -> UInt32 {
    (UInt32(a) << 24) | (UInt32(b) << 16) | (UInt32(c) << 8) | UInt32(d)
}

private func waitUntil(_ timeout: TimeInterval, _ condition: @escaping () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if condition() { return true }
        Thread.sleep(forTimeInterval: 0.01)
    }
    return condition()
}

final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ v: T) { value = v }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ v: T) { lock.lock(); value = v; lock.unlock() }
}

private func bindLoopbackPort(_ fd: Int32) -> UInt16 {
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_addr = in_addr(s_addr: 0)
    precondition(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1)
    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    precondition(rc == 0)
    var actual = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &actual) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &len)
        }
    }
    return UInt16(bigEndian: actual.sin_port)
}

private func startTCPEchoServer() -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
    precondition(fd >= 0)
    var reuse: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
    let port = bindLoopbackPort(fd)
    listen(fd, 16)
    Thread {
        while true {
            let client = accept(fd, nil, nil)
            if client < 0 { break }
            Thread {
                var buf = [UInt8](repeating: 0, count: 65536)
                while true {
                    let n = buf.withUnsafeMutableBytes { raw in
                        recv(client, raw.baseAddress!, raw.count, 0)
                    }
                    if n <= 0 { break }
                    _ = buf.withUnsafeBytes { raw in
                        send(client, raw.baseAddress!, n, 0)
                    }
                }
                close(client)
            }.start()
        }
    }.start()
    return port
}

private func startUDPEchoServer() -> UInt16 {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    precondition(fd >= 0)
    let port = bindLoopbackPort(fd)
    Thread {
        var buf = [UInt8](repeating: 0, count: 65535)
        while true {
            var from = sockaddr_in()
            var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = buf.withUnsafeMutableBytes { raw -> Int in
                withUnsafeMutablePointer(to: &from) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, raw.baseAddress!, raw.count, 0, $0, &fromLen)
                    }
                }
            }
            if n <= 0 { break }
            _ = buf.withUnsafeBytes { raw in
                withUnsafePointer(to: &from) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, raw.baseAddress!, n, 0, $0, fromLen)
                    }
                }
            }
        }
    }.start()
    return port
}

/// 读到 EOF 后才回一句话的服务：用于半关闭回归（对端 FIN 后仍须回完响应）。
private func startReadTillEOFThenReplyServer(reply: String) -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
    precondition(fd >= 0)
    var reuse: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
    let port = bindLoopbackPort(fd)
    listen(fd, 16)
    Thread {
        while true {
            let client = accept(fd, nil, nil)
            if client < 0 { break }
            Thread {
                var buf = [UInt8](repeating: 0, count: 4096)
                while true {
                    let n = buf.withUnsafeMutableBytes { raw in
                        recv(client, raw.baseAddress!, raw.count, 0)
                    }
                    if n <= 0 { break }
                }
                let out = [UInt8](reply.utf8)
                _ = out.withUnsafeBytes { raw in
                    send(client, raw.baseAddress!, out.count, 0)
                }
                close(client)
            }.start()
        }
    }.start()
    return port
}

private func makePair(localA: String, localB: String,
                      allowInboundB: Bool) -> (TunnelNetstack, TunnelNetstack) {
    final class Holder: @unchecked Sendable { var a: TunnelNetstack?; var b: TunnelNetstack? }
    let holder = Holder()
    let stackB = TunnelNetstack(
        localAddress: localB, dnsServers: [], mtu: 1280,
        allowInbound: allowInboundB,
        sendIPPacket: { pkt in _ = holder.a?.handleInboundIPPacket(pkt) })!
    let stackA = TunnelNetstack(
        localAddress: localA, dnsServers: [], mtu: 1280,
        sendIPPacket: { pkt in _ = holder.b?.handleInboundIPPacket(pkt) })!
    holder.a = stackA
    holder.b = stackB
    return (stackA, stackB)
}

@main
struct TunnelNetstackSelfTest {
    static func main() {
        let tcpPort = startTCPEchoServer()
        let udpPort = startUDPEchoServer()
        let halfClosePort = startReadTillEOFThenReplyServer(reply: "done-response")
        print("echo tcp=127.0.0.1:\(tcpPort) udp=127.0.0.1:\(udpPort) halfclose=127.0.0.1:\(halfClosePort)")

        let (a, b) = makePair(localA: "10.0.0.1", localB: "10.0.0.2", allowInboundB: true)
        testTCP(a: a, bPort: tcpPort)
        testTCPConcurrentInbound(a: a, bPort: tcpPort)
        testPassiveWindowScale(echoPort: tcpPort)
        testHalfClose(a: a, bPort: halfClosePort)
        testUDP(a: a, udpPort: udpPort)
        testICMP(a: a)
        testUDPIDLEExpiry(a: a)
        a.stop(); b.stop()

        let (c, d) = makePair(localA: "10.0.1.1", localB: "10.0.1.2", allowInboundB: false)
        testInboundDenied(c: c, tcpPort: tcpPort, udpPort: udpPort)
        testICMPStillAnswersWhenInboundDenied(c: c)
        c.stop(); d.stop()

        print("\n总计: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }

    static func testTCP(a: TunnelNetstack, bPort: UInt16) {
        print("=== TCP 主动拨号 + 被动建连本地转发 ===")
        let sem = DispatchSemaphore(value: 0)
        let connBox = Box<TunnelTCPConnection?>(nil)
        a.dialTCP(host: "10.0.0.2", port: bPort, timeout: 5) { result in
            if case .success(let conn) = result {
                connBox.set(conn)
            }
            sem.signal()
        }
        check(sem.wait(timeout: .now() + 6) == .success && connBox.get() != nil,
              "A 拨号到 B:\(bPort) 并完成被动建连")
        guard let conn = connBox.get() else { return }

        let received = Box<Data?>(nil)
        let echoSem = DispatchSemaphore(value: 0)
        func pump() {
            conn.receive(maximumLength: 65536) { data, isDone, _ in
                if let data, !data.isEmpty {
                    received.set(data)
                    echoSem.signal()
                    return
                }
                if isDone {
                    echoSem.signal()
                }
            }
        }
        pump()
        conn.send(Data("hello-tunnel".utf8)) { _ in }
        let gotEcho = echoSem.wait(timeout: .now() + 5) == .success
        let text = received.get().flatMap { String(data: $0, encoding: .utf8) } ?? ""
        check(gotEcho && text == "hello-tunnel", "TCP 数据往返（本地 echo 回环）: \(text)")
        conn.finishSend()
        conn.cancel()
    }

    private static func dialOrNil(_ a: TunnelNetstack, host: String, port: UInt16) -> TunnelTCPConnection? {
        let sem = DispatchSemaphore(value: 0)
        let box = Box<TunnelTCPConnection?>(nil)
        a.dialTCP(host: host, port: port, timeout: 5) { result in
            if case .success(let conn) = result {
                box.set(conn)
            }
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 6) == .success else { return nil }
        return box.get()
    }

    private static func exchangeOnce(_ conn: TunnelTCPConnection, _ message: String) -> String? {
        let received = Box<Data?>(nil)
        let sem = DispatchSemaphore(value: 0)
        func pump() {
            conn.receive(maximumLength: 65536) { data, isDone, _ in
                if let data, !data.isEmpty {
                    received.set(data)
                    sem.signal()
                } else if isDone {
                    sem.signal()
                }
            }
        }
        pump()
        conn.send(Data(message.utf8)) { _ in }
        guard sem.wait(timeout: .now() + 5) == .success else { return nil }
        return received.get().flatMap { String(data: $0, encoding: .utf8) }
    }

    /// 回归：同一本地服务端口的并发入站 TCP（第二条 SYN 不能被第一条连接挡住回 RST）。
    static func testTCPConcurrentInbound(a: TunnelNetstack, bPort: UInt16) {
        print("=== 同端口并发入站 TCP ===")
        guard let first = dialOrNil(a, host: "10.0.0.2", port: bPort) else {
            check(false, "第一条入站连接建立")
            return
        }
        guard let second = dialOrNil(a, host: "10.0.0.2", port: bPort) else {
            check(false, "第二条同端口入站连接建立（不被第一条占用挡住）")
            first.cancel()
            return
        }
        check(true, "同一 dstPort 的第二条并发入站连接建立成功")
        check(exchangeOnce(first, "first-conn") == "first-conn", "第一条并发连接回显")
        check(exchangeOnce(second, "second-conn") == "second-conn", "第二条并发连接回显")
        check(exchangeOnce(first, "first-again") == "first-again", "第一条连接在第二条建立后仍可用")
        first.cancel()
        second.cancel()
    }

    /// 回归：被动建连的窗口缩放取自 SYN 选项（WS 只出现在 SYN，第三个 ACK 不带）。
    /// 对端 ACK 通告 raw window=100、无选项时，正确实现按 100<<7 发完 3000B；
    /// 错误实现（ACK 时解析得 0）只发出 1460B。
    static func testPassiveWindowScale(echoPort: UInt16) {
        print("=== 被动建连 SYN Window Scale ===")
        let captured = Box<[Data]>([])
        let solo = TunnelNetstack(
            localAddress: "10.0.0.2", dnsServers: [], mtu: 1280,
            sendIPPacket: { pkt in captured.set(captured.get() + [pkt]) })!
        let conn = TunnelTCPConnection.passive(
            stack: solo, localIPv4: solo.localIPv4, localPort: 9999,
            remoteIPv4: be32(10, 0, 0, 1), remotePort: 41000,
            remoteSeq: 1000, mss: 1240,
            remoteWindowScale: 7, remoteMSS: 1200)
        conn.beginPassive()
        guard let synAck = captured.get().first, synAck.count >= 40 else {
            check(false, "被动连接发出 SYN-ACK")
            solo.stop()
            return
        }
        let ihl = Int(synAck[synAck.startIndex] & 0x0F) * 4
        let synAckSeq = synAck.readBE32(at: ihl + 4)
        captured.set([])

        var ack = Data()
        ack.appendBE16(41000)
        ack.appendBE16(9999)
        ack.appendBE32(1001)
        ack.appendBE32(synAckSeq &+ 1)
        ack.append(0x50)
        ack.append(0x10)
        ack.appendBE16(100)
        ack.appendBE16(0)
        ack.appendBE16(0)
        conn.handleSegment(ack)

        conn.send(Data(repeating: 0xAB, count: 3000)) { _ in }
        var payloadBytes = 0
        for pkt in captured.get() {
            let h = Int(pkt[pkt.startIndex] & 0x0F) * 4
            guard pkt.count >= h + 20 else { continue }
            let doff = Int((pkt[pkt.startIndex + h + 12] >> 4) & 0x0F) * 4
            payloadBytes += max(0, pkt.count - h - doff)
        }
        check(payloadBytes == 3000,
              "按 SYN 的 WS=7 计算窗口并一次发完 3000B（实际 \(payloadBytes)B）")
        conn.cancel()
        solo.stop()

        // 栈级：带 WS/MSS 选项的 SYN 应触发 SYN-ACK（入站路径解析选项不崩溃且建连）。
        let captured2 = Box<[Data]>([])
        let solo2 = TunnelNetstack(
            localAddress: "10.0.0.2", dnsServers: [], mtu: 1280,
            allowInbound: true,
            sendIPPacket: { pkt in captured2.set(captured2.get() + [pkt]) })!
        var seg = Data()
        seg.appendBE16(41001)
        seg.appendBE16(echoPort)
        seg.appendBE32(2000)
        seg.appendBE32(0)
        seg.append(0x70)
        seg.append(0x02)
        seg.appendBE16(64240)
        seg.appendBE16(0)
        seg.appendBE16(0)
        seg.append(contentsOf: [0x02, 0x04, 0x04, 0xB0, 0x01, 0x03, 0x03, 0x07])
        var pkt = Data()
        pkt.append(0x45); pkt.append(0)
        pkt.appendBE16(UInt16(20 + seg.count))
        pkt.appendBE16(1); pkt.appendBE16(0)
        pkt.append(64); pkt.append(6); pkt.appendBE16(0)
        pkt.appendBE32(be32(10, 0, 0, 1)); pkt.appendBE32(be32(10, 0, 0, 2))
        pkt.append(seg)
        check(solo2.handleInboundIPPacket(pkt), "带 WS/MSS 选项的 SYN 被栈消费")
        let synAckOut = captured2.get().first
        let flags: UInt8 = synAckOut.map { out in
            let h = Int(out[out.startIndex] & 0x0F) * 4
            return out[out.startIndex + h + 13]
        } ?? 0
        check(flags == 0x12, "回 SYN-ACK（flags=0x12，实际 \(String(format: "0x%02x", flags))）")
        solo2.stop()
    }

    /// 回归：对端干净半关闭后，本地服务的回包不能被隧道侧的 cancel/RST 截断。
    static func testHalfClose(a: TunnelNetstack, bPort: UInt16) {
        print("=== 半关闭后回包完整性 ===")
        guard let conn = dialOrNil(a, host: "10.0.0.2", port: bPort) else {
            check(false, "半关闭用例建连")
            return
        }
        let received = Box<Data>(Data())
        let done = DispatchSemaphore(value: 0)
        func pump() {
            conn.receive(maximumLength: 65536) { data, isDone, _ in
                if let data, !data.isEmpty {
                    received.set(received.get() + data)
                }
                if isDone {
                    done.signal()
                } else {
                    pump()
                }
            }
        }
        pump()
        conn.send(Data("request-body".utf8)) { _ in }
        conn.finishSend()
        let finished = done.wait(timeout: .now() + 6) == .success
        let text = String(data: received.get(), encoding: .utf8) ?? ""
        check(finished && text == "done-response",
              "对端 FIN 半关闭后服务端回包完整到达: \(text)")
        conn.cancel()
    }

    static func testUDP(a: TunnelNetstack, udpPort: UInt16) {
        print("=== 双向 UDP 会话（经入站转发到本机 UDP echo） ===")
        let replies = Box<[String]>([])
        let port = a.openUDP(
            remoteIP: be32(10, 0, 0, 2), remotePort: udpPort,
            onPacket: { data in
                let text = String(data: data, encoding: .utf8) ?? ""
                replies.set(replies.get() + [text])
            })
        _ = a.sendUDP(localPort: port, payload: Data("udp-one".utf8))
        check(waitUntil(5) { replies.get().contains("udp-one") }, "UDP 首包往返")
        _ = a.sendUDP(localPort: port, payload: Data("udp-two".utf8))
        check(waitUntil(5) { replies.get().contains("udp-two") }, "UDP 会话复用（第二包同端口）")
        a.closeUDP(localPort: port)
        check(a.udpSessionCount == 0, "UDP 会话关闭后计数清零")
    }

    static func testICMP(a: TunnelNetstack) {
        print("=== ICMP Echo：ping 与入站应答 ===")
        let sem = DispatchSemaphore(value: 0)
        let resultBox = Box<Bool>(false)
        a.ping(host: "10.0.0.2", timeout: 3) { result in
            if case .success = result {
                resultBox.set(true)
            }
            sem.signal()
        }
        check(sem.wait(timeout: .now() + 4) == .success && resultBox.get(),
              "ping 对端虚拟 IP 收到 Echo Reply")

        let captured = Box<[Data]>([])
        let solo = TunnelNetstack(
            localAddress: "10.0.0.9", dnsServers: [], mtu: 1280,
            sendIPPacket: { pkt in captured.set(captured.get() + [pkt]) })!
        var icmp = Data()
        icmp.append(8); icmp.append(0); icmp.appendBE16(0)
        icmp.appendBE16(0x1234); icmp.appendBE16(7)
        icmp.append(Data("pingdata".utf8))
        let icmpCsum = TunnelNetstack.checksum(icmp)
        // checksum 为 0 时占位即正确；此处 icmp 头两字节已是 0，重新计算需先清零
        var icmpMsg = icmp
        icmpMsg[2] = UInt8(icmpCsum >> 8)
        icmpMsg[3] = UInt8(icmpCsum & 0xFF)
        var pkt = Data()
        pkt.append(0x45); pkt.append(0)
        pkt.appendBE16(UInt16(20 + icmpMsg.count))
        pkt.appendBE16(1); pkt.appendBE16(0)
        pkt.append(64); pkt.append(1); pkt.appendBE16(0)
        pkt.appendBE32(be32(10, 0, 0, 2)); pkt.appendBE32(be32(10, 0, 0, 9))
        let hdrCsum = TunnelNetstack.checksum(pkt)
        pkt[10] = UInt8(hdrCsum >> 8)
        pkt[11] = UInt8(hdrCsum & 0xFF)
        pkt.append(icmpMsg)
        check(solo.handleInboundIPPacket(pkt), "入站 Echo Request 被协议栈消费")
        let replies = captured.get()
        check(replies.count == 1, "协议栈发出一帧 Echo Reply")
        if let reply = replies.first, reply.count >= 28 {
            let ihl = Int((reply[reply.startIndex] & 0x0F)) * 4
            let type = reply[reply.startIndex + ihl]
            let id = reply.readBE16(at: ihl + 4)
            let seq = reply.readBE16(at: ihl + 6)
            let payload = Data(reply[(reply.startIndex + ihl + 8)..<reply.endIndex])
            check(type == 0 && id == 0x1234 && seq == 7
                  && payload == Data("pingdata".utf8),
                  "Echo Reply 类型/标识/序号/载荷与请求一致")
            let header = Data(reply[reply.startIndex..<(reply.startIndex + ihl)])
            let icmpSegment = Data(reply[(reply.startIndex + ihl)..<reply.endIndex])
            check(TunnelNetstack.checksum(header) == 0
                  && TunnelNetstack.checksum(icmpSegment) == 0,
                  "Echo Reply 的 IP 头与 ICMP 校验和均正确")
        } else {
            check(false, "Echo Reply 帧完整")
        }
        solo.stop()
    }

    static func testUDPIDLEExpiry(a: TunnelNetstack) {
        print("=== UDP 会话空闲超时回收 ===")
        let expired = Box<Bool>(false)
        let port = a.openUDP(
            remoteIP: be32(10, 0, 0, 2), remotePort: 53, idleTimeout: 1,
            onPacket: { _ in },
            onExpire: { expired.set(true) })
        _ = a.sendUDP(localPort: port, payload: Data("dns".utf8))
        check(waitUntil(3) { expired.get() }, "空闲超时后会话被回收并回调")
        check(!a.sendUDP(localPort: port, payload: Data("x".utf8)),
              "回收后发送返回 false")
    }

    static func testInboundDenied(c: TunnelNetstack, tcpPort: UInt16, udpPort: UInt16) {
        print("=== allowInbound=false 的拒绝行为 ===")
        let sem = DispatchSemaphore(value: 0)
        let failureBox = Box<Bool>(false)
        c.dialTCP(host: "10.0.1.2", port: tcpPort, timeout: 3) { result in
            if case .failure = result {
                failureBox.set(true)
            }
            sem.signal()
        }
        check(sem.wait(timeout: .now() + 4) == .success && failureBox.get(),
              "TCP SYN 被 RST，拨号明确失败")

        let udpReplies = Box<[Data]>([])
        let port = c.openUDP(
            remoteIP: be32(10, 0, 1, 2), remotePort: udpPort,
            onPacket: { data in udpReplies.set(udpReplies.get() + [data]) })
        _ = c.sendUDP(localPort: port, payload: Data("nope".utf8))
        let answered = waitUntil(1.5) { !udpReplies.get().isEmpty }
        check(!answered, "UDP 入站被丢弃（1.5 秒内无回包）")
        c.closeUDP(localPort: port)
    }

    static func testICMPStillAnswersWhenInboundDenied(c: TunnelNetstack) {
        print("=== allowInbound=false 时 ICMP Echo 仍应答 ===")
        let sem = DispatchSemaphore(value: 0)
        let okBox = Box<Bool>(false)
        c.ping(host: "10.0.1.2", timeout: 3) { result in
            if case .success = result {
                okBox.set(true)
            }
            sem.signal()
        }
        check(sem.wait(timeout: .now() + 4) == .success && okBox.get(),
              "ping 在入站关闭时仍收到 Echo Reply")
    }
}
