import Foundation

/// 原生协议自检共用的本机 TCP/UDP 回显服务与流辅助。
///
/// 这些只用于 Tools 下的命令行探针，不编进 App target。

func selftestNow() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

func selftestEnv(_ key: String, _ fallback: String = "") -> String {
    (ProcessInfo.processInfo.environment[key] ?? fallback)
        .trimmingCharacters(in: .whitespaces)
}

func selftestFail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

/// 自检用的单值盒子（回调与主线程之间传结果）。
final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: T?
    init(_ value: T? = nil) { storage = value }
    var value: T? {
        lock.lock(); defer { lock.unlock() }
        return storage
    }
    func set(_ value: T) {
        lock.lock(); storage = value; lock.unlock()
    }
}

final class EchoServers: @unchecked Sendable {
    let tcpPort: UInt16
    let udpPort: UInt16
    private var tcpFD: Int32 = -1
    private var udpFD: Int32 = -1
    private let lock = NSLock()
    private var closed = false

    init() {
        let tcp = socket(AF_INET, SOCK_STREAM, 0)
        let udp = socket(AF_INET, SOCK_DGRAM, 0)
        guard tcp >= 0, udp >= 0 else { selftestFail("socket 创建失败") }
        var yes: Int32 = 1
        setsockopt(tcp, SOL_SOCKET, SO_REUSEADDR, &yes,
                   socklen_t(MemoryLayout<Int32>.size))
        var tcpAddr = sockaddr_in()
        tcpAddr.sin_family = sa_family_t(AF_INET)
        tcpAddr.sin_port = 0
        inet_pton(AF_INET, "127.0.0.1", &tcpAddr.sin_addr)
        var tcpLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let tcpRC = withUnsafePointer(to: &tcpAddr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(tcp, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard tcpRC == 0, listen(tcp, 16) == 0 else {
            selftestFail("TCP echo bind/listen 失败")
        }
        _ = withUnsafeMutablePointer(to: &tcpAddr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(tcp, $0, &tcpLen)
            }
        }

        var udpAddr = sockaddr_in()
        udpAddr.sin_family = sa_family_t(AF_INET)
        udpAddr.sin_port = 0
        inet_pton(AF_INET, "127.0.0.1", &udpAddr.sin_addr)
        var udpLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let udpRC = withUnsafePointer(to: &udpAddr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(udp, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard udpRC == 0 else { selftestFail("UDP echo bind 失败") }
        _ = withUnsafeMutablePointer(to: &udpAddr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(udp, $0, &udpLen)
            }
        }

        tcpPort = UInt16(bigEndian: tcpAddr.sin_port)
        udpPort = UInt16(bigEndian: udpAddr.sin_port)
        tcpFD = tcp
        udpFD = udp

        Thread.detachNewThread { [weak self] in self?.runTCP() }
        Thread.detachNewThread { [weak self] in self?.runUDP() }
    }

    private func runTCP() {
        while !isClosed {
            let client = accept(tcpFD, nil, nil)
            if client < 0 { return }
            Thread.detachNewThread { [weak self] in self?.echoTCP(client) }
        }
    }

    private func echoTCP(_ client: Int32) {
        defer { Darwin.close(client) }
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = recv(client, &buffer, buffer.count, 0)
            if n <= 0 { return }
            var written = 0
            while written < n {
                let sent = buffer.withUnsafeBytes { raw in
                    send(client, raw.baseAddress!.advanced(by: written),
                         n - written, 0)
                }
                if sent <= 0 { return }
                written += sent
            }
        }
    }

    private func runUDP() {
        var buffer = [UInt8](repeating: 0, count: 65536)
        while !isClosed {
            var from = sockaddr_storage()
            var fromLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = withUnsafeMutablePointer(to: &from) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(udpFD, &buffer, buffer.count, 0, $0, &fromLen)
                }
            }
            if n <= 0 { return }
            _ = withUnsafePointer(to: &from) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(udpFD, buffer, n, 0, $0, fromLen)
                }
            }
        }
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    func stop() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        if tcpFD >= 0 { shutdown(tcpFD, SHUT_RDWR); Darwin.close(tcpFD) }
        if udpFD >= 0 { Darwin.close(udpFD) }
    }
}

func sendAll(_ stream: ProxyStream, _ data: Data) -> Error? {
    let chunk = 64 * 1024
    var offset = 0
    while offset < data.count {
        let take = min(chunk, data.count - offset)
        let piece = data.subdata(in: offset..<(offset + take))
        let semaphore = DispatchSemaphore(value: 0)
        let box = LockedBox<Error>()
        stream.send(piece) { error in
            if let error { box.set(error) }
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            return DialerError.transport("发送超时")
        }
        if let failure = box.value { return failure }
        offset += take
    }
    return nil
}

func readExactly(_ stream: ProxyStream, _ count: Int) -> Data? {
    var out = Data()
    while out.count < count {
        let semaphore = DispatchSemaphore(value: 0)
        let dataBox = LockedBox<Data>()
        let eofBox = LockedBox<Bool>()
        let errorBox = LockedBox<Error>()
        stream.receive(maximumLength: min(64 * 1024, count - out.count)) {
            data, done, error in
            if let data { dataBox.set(data) }
            eofBox.set(done)
            if let error { errorBox.set(error) }
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 30) == .timedOut { return nil }
        if let failure = errorBox.value {
            print("读失败: \(failure)")
            return nil
        }
        if let data = dataBox.value, !data.isEmpty {
            out.append(data)
            continue
        }
        if eofBox.value == true { return nil }
    }
    return out
}
