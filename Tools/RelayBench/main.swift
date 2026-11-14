import Darwin
import Foundation
import Network

/// NativeRelay 的独立基准。
///
/// 链路刻意与真实环境同形：
///
///     本程序(bench fd) ⇄ 回环 TCP ⇄ NativeRelay(fd) ⇄ NWConnection ⇄ 本地 SOCKS5 ⇄ 目标
///
/// 真实环境里 NativeRelay 的 fd 也不是 socketpair，而是 hev 的 SOCKS5 客户端
/// 连到我们监听端口后 accept 出来的**回环 TCP socket**。所以这里也必须用回环
/// TCP，而不是 socketpair——后者的缓冲区行为完全不同，测出来的数字没有意义。
///
/// 用法：RelayBench [--direction down|up|both] [--size MB]
///
/// 退出码：0 = 跑完；非 0 = 建链失败或数据不完整（基准本身没跑起来）。

// MARK: - 参数

setvbuf(stdout, nil, _IONBF, 0)

var direction = "both"
var sizeMB = 128
do {
    var args = Array(CommandLine.arguments.dropFirst())
    while !args.isEmpty {
        let a = args.removeFirst()
        switch a {
        case "--direction":
            guard !args.isEmpty else { fatalError("--direction 缺值") }
            direction = args.removeFirst()
        case "--size":
            guard !args.isEmpty else { fatalError("--size 缺值") }
            sizeMB = Int(args.removeFirst()) ?? sizeMB
        default:
            fatalError("未知参数 \(a)")
        }
    }
}
guard ["down", "up", "both", "half"].contains(direction), sizeMB > 0 else {
    fatalError("参数无效 direction=\(direction) size=\(sizeMB)")
}

let totalBytes = sizeMB * 1024 * 1024
let queue = DispatchQueue(label: "relaybench")

// MARK: - 小工具

func nowNs() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

func report(_ name: String, bytes: Int, nanoseconds: UInt64) {
    let mb = Double(bytes) / 1024.0 / 1024.0
    let s = Double(nanoseconds) / 1e9
    print(String(format: "%-4@ %8.1f MB  %7.3f s  %8.1f MB/s",
                 name as NSString, mb, s, mb / s))
}

@discardableResult
func writeAll(_ fd: Int32, _ data: Data) -> Bool {
    var ok = true
    data.withUnsafeBytes { raw in
        guard var p = raw.baseAddress else { return }
        var left = raw.count
        while left > 0 {
            let n = write(fd, p, left)
            if n > 0 {
                left -= n
                p = p.advanced(by: n)
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                ok = false
                return
            }
        }
    }
    return ok
}

func readSome(_ fd: Int32, _ buf: UnsafeMutableRawPointer, _ cap: Int) -> Int {
    while true {
        let n = read(fd, buf, cap)
        if n < 0 && errno == EINTR { continue }
        return n
    }
}

func readFully(_ fd: Int32, _ buf: UnsafeMutableRawPointer, _ n: Int) -> Bool {
    var got = 0
    while got < n {
        let r = read(fd, buf.advanced(by: got), n - got)
        if r > 0 { got += r; continue }
        if r < 0 && errno == EINTR { continue }
        return false
    }
    return true
}

func makeListenSocket(_ port: UInt16 = 0) -> (fd: Int32, port: UInt16) {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { fatalError("socket: \(errno)") }
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let rc = withUnsafePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard rc == 0, listen(fd, 128) == 0 else { fatalError("bind/listen: \(errno)") }
    var bound = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &bound) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &len)
        }
    }
    return (fd, UInt16(bigEndian: bound.sin_port))
}

func acceptOne(_ listenFD: Int32) -> Int32 {
    while true {
        let c = accept(listenFD, nil, nil)
        if c >= 0 { return c }
        if errno != EINTR { fatalError("accept: \(errno)") }
    }
}

func connectLoopback(_ port: UInt16) -> Int32 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { fatalError("socket: \(errno)") }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let rc = withUnsafePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard rc == 0 else { fatalError("connect: \(errno)") }
    return fd
}

// MARK: - 目标服务器

/// 下载方向：目标只回发数据。
func startSourceTarget(bytes: Int) -> UInt16 {
    let (lfd, port) = makeListenSocket()
    Thread.detachNewThread {
        let c = acceptOne(lfd)
        let chunk = Data(repeating: 0xAB, count: 256 * 1024)
        var left = bytes
        while left > 0 {
            let n = min(left, chunk.count)
            guard writeAll(c, chunk.prefix(n)) else { break }
            left -= n
        }
        close(c)
        close(lfd)
    }
    return port
}

/// 上传方向：目标只收数据，收满后回 1 字节。
func startSinkTarget(bytes: Int) -> (port: UInt16, done: DispatchSemaphore) {
    let (lfd, port) = makeListenSocket()
    let done = DispatchSemaphore(value: 0)
    Thread.detachNewThread {
        let c = acceptOne(lfd)
        var buf = [UInt8](repeating: 0, count: 256 * 1024)
        var got = 0
        while got < bytes {
            let n = buf.withUnsafeMutableBytes { readSome(c, $0.baseAddress!, $0.count) }
            guard n > 0 else { break }
            got += n
        }
        if got != bytes {
            FileHandle.standardError.write(Data("目标只收到 \(got)/\(bytes)\n".utf8))
            exit(2)
        }
        _ = writeAll(c, Data([0x01]))
        close(c)
        close(lfd)
        done.signal()
    }
    return (port, done)
}

// MARK: - 本地 SOCKS5 服务器

/// 只为基准服务：阻塞实现，线程数无所谓。每个 CONNECT 连到请求里的目标。
func startSocksServer() -> UInt16 {
    let (lfd, port) = makeListenSocket()
    Thread.detachNewThread {
        while true {
            let c = acceptOne(lfd)
            Thread.detachNewThread { handleSocks(c) }
        }
    }
    return port
}

func handleSocks(_ c: Int32) {
    defer { close(c) }
    var hdr = [UInt8](repeating: 0, count: 2)
    guard readFully(c, &hdr, 2) else { return }
    var methods = [UInt8](repeating: 0, count: Int(hdr[1]))
    guard readFully(c, &methods, methods.count) else { return }
    _ = writeAll(c, Data([0x05, 0x00]))

    var req = [UInt8](repeating: 0, count: 4)
    guard readFully(c, &req, 4) else { return }
    var host: String
    switch req[3] {
    case 0x01:
        var ip = [UInt8](repeating: 0, count: 4)
        guard readFully(c, &ip, 4) else { return }
        host = ip.map(String.init).joined(separator: ".")
    case 0x03:
        var l = [UInt8](repeating: 0, count: 1)
        guard readFully(c, &l, 1) else { return }
        var d = [UInt8](repeating: 0, count: Int(l[0]))
        guard readFully(c, &d, d.count) else { return }
        host = String(decoding: d, as: UTF8.self)
    default:
        return
    }
    var p = [UInt8](repeating: 0, count: 2)
    guard readFully(c, &p, 2) else { return }
    let tport = UInt16(p[0]) << 8 | UInt16(p[1])
    guard host == "127.0.0.1" else { return }
    let up = connectLoopback(tport)
    _ = writeAll(c, Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))

    // client → target
    Thread.detachNewThread {
        var buf = [UInt8](repeating: 0, count: 256 * 1024)
        while true {
            let n = buf.withUnsafeMutableBytes { readSome(c, $0.baseAddress!, $0.count) }
            guard n > 0, writeAll(up, Data(buf[0..<n])) else { break }
        }
        // 只关写侧：读侧还归主循环，提前 close 会让它还活着的 read 拿到 EBADF
        shutdown(up, SHUT_WR)
    }
    // target → client
    var buf = [UInt8](repeating: 0, count: 256 * 1024)
    while true {
        let n = buf.withUnsafeMutableBytes { readSome(up, $0.baseAddress!, $0.count) }
        guard n > 0, writeAll(c, Data(buf[0..<n])) else { break }
    }
    shutdown(c, SHUT_WR)
    close(up)
}

// MARK: - 一次完整链路

/// 建立「bench fd ⇄ 回环 TCP ⇄ relay fd」，并用 SOCKS5Dialer 连到目标。
/// 返回 (relay, bench 端 fd)。relay 已由 active 表持有。
func establish(socksPort: UInt16, targetPort: UInt16) -> (NativeRelay, Int32) {
    let (lfd, port) = makeListenSocket()
    let benchFD = connectLoopback(port)
    let relayFD = acceptOne(lfd)
    close(lfd)

    let dialer = SOCKS5Dialer(name: "bench",
                              config: ["server": "127.0.0.1", "port": "\(socksPort)"])
    let ready = DispatchSemaphore(value: 0)
    nonisolated(unsafe) var relay: NativeRelay?
    nonisolated(unsafe) var failure: Error?
    dialer.connect(host: "127.0.0.1", port: targetPort, queue: queue) { result in
        switch result {
        case .success(let stream):
            let r = NativeRelay(fd: relayFD, stream: stream, queue: queue)
            NativeRelay.retain(r)
            r.start()
            relay = r
        case .failure(let e):
            failure = e
        }
        ready.signal()
    }
    ready.wait()
    if let failure {
        fatalError("拨号失败：\(failure)")
    }
    return (relay!, benchFD)
}

// MARK: - 两个方向

func benchmarkDownload(socksPort: UInt16) {
    let targetPort = startSourceTarget(bytes: totalBytes)
    let (_, benchFD) = establish(socksPort: socksPort, targetPort: targetPort)

    var buf = [UInt8](repeating: 0, count: 1024 * 1024)
    var got = 0
    var start: UInt64 = 0
    while got < totalBytes {
        let n = buf.withUnsafeMutableBytes { readSome(benchFD, $0.baseAddress!, $0.count) }
        guard n > 0 else { break }
        if start == 0 { start = nowNs() }
        got += n
    }
    let end = nowNs()
    close(benchFD)
    guard got == totalBytes, start > 0 else {
        fatalError("下载只收到 \(got)/\(totalBytes)")
    }
    report("down", bytes: got, nanoseconds: end - start)
}

func benchmarkUpload(socksPort: UInt16) {
    let (targetPort, done) = startSinkTarget(bytes: totalBytes)
    let (_, benchFD) = establish(socksPort: socksPort, targetPort: targetPort)

    let chunk = Data(repeating: 0xCD, count: 256 * 1024)
    var sent = 0
    var start: UInt64 = 0
    while sent < totalBytes {
        let n = min(totalBytes - sent, chunk.count)
        if start == 0 { start = nowNs() }
        guard writeAll(benchFD, chunk.prefix(n)) else {
            fatalError("写 bench fd 失败，已发 \(sent)")
        }
        sent += n
    }
    // 等目标确认收满：排掉管道里的尾巴，否则量的是“本机发出”而不是“对端收到”
    done.wait()
    let end = nowNs()
    close(benchFD)
    report("up", bytes: sent, nanoseconds: end - start)
}

/// 半关闭：客户端发完就 shutdown(SHUT_WR)，目标随后回 8 字节并关闭。
///
/// 这条用例防的是「读到 EOF 就把整条连接拆掉」——那样上行的收尾会连带
/// 掐掉下行，HTTP 里客户端半关闭后等响应的场景会直接失败。
func benchmarkHalfClose(socksPort: UInt16) {
    let (lfd, targetPort) = makeListenSocket()
    let countBox = UnsafeMutablePointer<UInt64>.allocate(capacity: 1)
    countBox.initialize(to: 0)
    let done = DispatchSemaphore(value: 0)
    Thread.detachNewThread {
        let c = acceptOne(lfd)
        var buf = [UInt8](repeating: 0, count: 256 * 1024)
        var got: UInt64 = 0
        while true {
            let n = buf.withUnsafeMutableBytes { readSome(c, $0.baseAddress!, $0.count) }
            guard n > 0 else { break }
            got += UInt64(n)
        }
        countBox.pointee = got
        var be = got.bigEndian
        _ = withUnsafeBytes(of: &be) { writeAll(c, Data($0)) }
        close(c)
        close(lfd)
        done.signal()
    }

    let (_, benchFD) = establish(socksPort: socksPort, targetPort: targetPort)
    let chunk = Data(repeating: 0xEF, count: 256 * 1024)
    var sent = 0
    while sent < totalBytes {
        let n = min(totalBytes - sent, chunk.count)
        guard writeAll(benchFD, chunk.prefix(n)) else { fatalError("半关闭用例：写失败") }
        sent += n
    }
    shutdown(benchFD, SHUT_WR)

    var reply = [UInt8](repeating: 0, count: 8)
    guard reply.withUnsafeMutableBytes({ readFully(benchFD, $0.baseAddress!, 8) }) else {
        fatalError("半关闭用例：没收到响应")
    }
    var echoed: UInt64 = 0
    for b in reply { echoed = echoed << 8 | UInt64(b) }
    done.wait()
    close(benchFD)
    defer { countBox.deallocate() }
    guard Int(echoed) == sent, Int(countBox.pointee) == sent else {
        fatalError("半关闭用例：目标收到 \(countBox.pointee)，回显 \(echoed)，发送 \(sent)")
    }
    print("half   半关闭通过（\(sent / 1024 / 1024) MB 上行 + 响应回读）")
}

// MARK: - main

print("NativeRelay 基准  size=\(sizeMB)MB  direction=\(direction)")
let socksPort = startSocksServer()
if direction == "down" || direction == "both" {
    benchmarkDownload(socksPort: socksPort)
}
if direction == "up" || direction == "both" {
    benchmarkUpload(socksPort: socksPort)
}
if direction == "half" || direction == "both" {
    benchmarkHalfClose(socksPort: socksPort)
}
exit(0)
