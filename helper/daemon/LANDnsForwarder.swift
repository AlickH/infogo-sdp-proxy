import Foundation
import Darwin
import FlameShared

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
/// 局域网 DNS 代理：严格仅绑定 `<Mac_LAN_IP>:53`（UDP + TCP），
/// 禁止绑定 `0.0.0.0:53` 或 `127.0.0.1:53`。
/// 正常模式下转发至 `198.18.0.2:53`（经 utun 由 FlameNE DnsProxy 处理），
/// 看门狗检测到 FlameNE 断开或休眠时立即无缝降级至物理上游 DNS。
final class LANDnsForwarder: @unchecked Sendable {
    private static let neDNSIP = "198.18.0.2"
    private static let dnsPort: UInt16 = 53

    private let lock = NSLock()
    private let listenQueue = DispatchQueue(label: "com.alick.flame.helper.landns.listen", qos: .userInitiated)
    private let workerQueue = DispatchQueue(label: "com.alick.flame.helper.landns.worker", qos: .userInitiated, attributes: .concurrent)

    private var boundIP: String?
    private var udpFD: Int32 = -1
    private var tcpFD: Int32 = -1
    private var udpSource: DispatchSourceRead?
    private var tcpSource: DispatchSourceRead?

    private var degradedToDirect = false
    private var directUpstreams: [String] = ["223.5.5.5", "8.8.8.8"]

    var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return udpFD >= 0
    }

    var isDegraded: Bool {
        lock.lock()
        defer { lock.unlock() }
        return degradedToDirect
    }

    func setDegraded(_ degraded: Bool, directUpstreams: [String]) {
        lock.lock()
        self.degradedToDirect = degraded
        if !directUpstreams.isEmpty {
            self.directUpstreams = directUpstreams
        }
        lock.unlock()
    }

    @discardableResult
    func start(bindIP: String, directUpstreams: [String], degraded: Bool) -> Bool {
        guard let addr = GatewayRuleBuilder.parseIPv4(bindIP) else { return false }
        // 严格禁止绑定 0.0.0.0 或 127.x
        let hostIP = UInt32(bigEndian: addr.s_addr)
        guard hostIP != 0, (hostIP >> 24) != 127 else { return false }

        lock.lock()
        self.degradedToDirect = degraded
        if !directUpstreams.isEmpty {
            self.directUpstreams = directUpstreams
        }
        if boundIP == bindIP && udpFD >= 0 {
            lock.unlock()
            return true
        }
        lock.unlock()

        stop()

        guard let ufd = makeBoundSocket(type: SOCK_DGRAM, addr: addr) else {
            HelperLog.log(.error, "lan-dns", "LANDnsForwarder UDP bind \(bindIP):53 failed errno=\(errno)")
            return false
        }
        var tfd = makeBoundSocket(type: SOCK_STREAM, addr: addr) ?? -1
        if tfd >= 0 {
            if listen(tfd, 32) < 0 {
                close(tfd)
                tfd = -1
            }
        }

        let uSrc = DispatchSource.makeReadSource(fileDescriptor: ufd, queue: listenQueue)
        uSrc.setEventHandler { [weak self] in
            self?.handleUDPReadable()
        }
        uSrc.setCancelHandler {
            Darwin.close(ufd)
        }

        var tSrc: DispatchSourceRead?
        if tfd >= 0 {
            let boundTFD = tfd
            let src = DispatchSource.makeReadSource(fileDescriptor: boundTFD, queue: listenQueue)
            src.setEventHandler { [weak self] in
                self?.handleTCPAcceptable()
            }
            src.setCancelHandler {
                Darwin.close(boundTFD)
            }
            tSrc = src
        }

        lock.lock()
        self.boundIP = bindIP
        self.udpFD = ufd
        self.tcpFD = tfd
        self.udpSource = uSrc
        self.tcpSource = tSrc
        lock.unlock()

        uSrc.resume()
        tSrc?.resume()
        return true
    }

    func stop() {
        listenQueue.sync {
            lock.lock()
            let uSrc = udpSource
            let tSrc = tcpSource
            udpSource = nil
            tcpSource = nil
            udpFD = -1
            tcpFD = -1
            boundIP = nil
            lock.unlock()

            uSrc?.cancel()
            tSrc?.cancel()
        }
    }

    private func makeBoundSocket(type: Int32, addr: in_addr) -> Int32? {
        let fd = socket(AF_INET, type, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = Self.dnsPort.bigEndian
        sin.sin_addr = addr

        let rc = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            close(fd)
            return nil
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        return fd
    }

    private func currentUpstreamList() -> [String] {
        lock.lock()
        let degraded = degradedToDirect
        let direct = directUpstreams
        lock.unlock()
        return degraded ? direct : [Self.neDNSIP]
    }

    private func handleUDPReadable() {
        lock.lock()
        let fd = udpFD
        lock.unlock()
        guard fd >= 0 else { return }

        var buf = [UInt8](repeating: 0, count: 4096)
        for _ in 0..<64 {
            var clientAddr = sockaddr_in()
            var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    recvfrom(fd, &buf, buf.count, 0, sa, &addrLen)
                }
            }
            if n <= 0 { break }
            let query = Data(buf[0..<n])
            let peer = clientAddr
            let upstreams = currentUpstreamList()
            workerQueue.async { [weak self] in
                guard let self, let resp = Self.forwardUDP(query: query, upstreams: upstreams) else { return }
                self.sendUDPReply(resp, to: peer)
            }
        }
    }

    private func sendUDPReply(_ data: Data, to peer: sockaddr_in) {
        lock.lock()
        let fd = udpFD
        lock.unlock()
        guard fd >= 0 else { return }
        var addr = peer
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(fd, base, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private func handleTCPAcceptable() {
        lock.lock()
        let fd = tcpFD
        lock.unlock()
        guard fd >= 0 else { return }

        while true {
            let clientFD = accept(fd, nil, nil)
            if clientFD < 0 { break }
            let cflags = fcntl(clientFD, F_GETFL, 0)
            if cflags >= 0 && (cflags & O_NONBLOCK) != 0 {
                _ = fcntl(clientFD, F_SETFL, cflags & ~O_NONBLOCK)
            }
            let upstreams = currentUpstreamList()
            workerQueue.async {
                Self.handleTCPClient(fd: clientFD, upstreams: upstreams)
            }
        }
    }

    private static func handleTCPClient(fd: Int32, upstreams: [String]) {
        defer { close(fd) }
        var tv = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var lenBuf = [UInt8](repeating: 0, count: 2)
        guard readExact(fd: fd, buf: &lenBuf, count: 2) else { return }
        let msgLen = Int(lenBuf[0]) << 8 | Int(lenBuf[1])
        guard msgLen >= 12 && msgLen <= 4096 else { return }

        var queryBuf = [UInt8](repeating: 0, count: msgLen)
        guard readExact(fd: fd, buf: &queryBuf, count: msgLen) else { return }

        let queryData = Data(queryBuf)
        let resp = forwardTCPOrUDP(query: queryData, upstreams: upstreams)
        guard let resp, resp.count <= 65535 else {
            return
        }
        var out = Data(capacity: 2 + resp.count)
        out.append(UInt8((resp.count >> 8) & 0xFF))
        out.append(UInt8(resp.count & 0xFF))
        out.append(resp)
        out.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let w = write(fd, base.advanced(by: sent), raw.count - sent)
                if w < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if w == 0 { break }
                sent += w
            }
        }
    }

    private static func readExact(fd: Int32, buf: inout [UInt8], count: Int) -> Bool {
        var offset = 0
        while offset < count {
            let r = buf.withUnsafeMutableBytes { raw in
                read(fd, raw.baseAddress!.advanced(by: offset), count - offset)
            }
            if r < 0 {
                if errno == EINTR { continue }
                return false
            }
            if r == 0 { return false }
            offset += r
        }
        return true
    }

    private static func forwardTCPOrUDP(query: Data, upstreams: [String]) -> Data? {
        for upstream in upstreams {
            if upstream != neDNSIP, let tcpResp = forwardTCP(query: query, upstream: upstream) {
                return tcpResp
            }
            if let udpResp = forwardUDP(query: query, upstreams: [upstream]) {
                return udpResp
            }
        }
        return nil
    }

    private static func forwardTCP(query: Data, upstream: String) -> Data? {
        guard let addr = GatewayRuleBuilder.parseIPv4(upstream) else { return nil }
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return nil }
        defer { close(sock) }

        var tv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = dnsPort.bigEndian
        sin.sin_addr = addr

        let connRC = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connRC == 0 else { return nil }

        var framed = Data(capacity: 2 + query.count)
        framed.append(UInt8((query.count >> 8) & 0xFF))
        framed.append(UInt8(query.count & 0xFF))
        framed.append(query)
        let writeOK = framed.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            var sent = 0
            while sent < raw.count {
                let w = write(sock, base.advanced(by: sent), raw.count - sent)
                if w < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                if w == 0 { return false }
                sent += w
            }
            return true
        }
        guard writeOK else { return nil }

        var respLenBuf = [UInt8](repeating: 0, count: 2)
        guard readExact(fd: sock, buf: &respLenBuf, count: 2) else { return nil }
        let respLen = Int(respLenBuf[0]) << 8 | Int(respLenBuf[1])
        guard respLen >= 12 && respLen <= 65535 else { return nil }
        var respBuf = [UInt8](repeating: 0, count: respLen)
        guard readExact(fd: sock, buf: &respBuf, count: respLen) else { return nil }
        return Data(respBuf)
    }

    private static func forwardUDP(query: Data, upstreams: [String]) -> Data? {
        for upstream in upstreams {
            guard let addr = GatewayRuleBuilder.parseIPv4(upstream) else { continue }
            let sock = socket(AF_INET, SOCK_DGRAM, 0)
            guard sock >= 0 else { continue }
            defer { close(sock) }

            var tv = timeval(tv_sec: 1, tv_usec: 500_000)
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = dnsPort.bigEndian
            sin.sin_addr = addr

            let sent = query.withUnsafeBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return withUnsafePointer(to: &sin) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        sendto(sock, base, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            guard sent == query.count else { continue }

            var respBuf = [UInt8](repeating: 0, count: 4096)
            let r = recv(sock, &respBuf, respBuf.count, 0)
            if r >= 12 {
                return Data(respBuf[0..<r])
            }
        }
        return nil
    }
}
#endif
