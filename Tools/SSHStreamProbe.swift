// SSHDialer / SSHProxyStream 的真实 sshd 自检（由 scripts/run-ssh-selftest.sh 编译）。
//
// 走完整 Swift 路径：DialerRegistry 里用的同一个 SSHDialer → SSHProxyStream →
// SSHClient（libssh2）。C 层的细节由 Tools/SSHClientProbe.m 覆盖；这里验证
// Swift 适配层的回调、半关闭与错误传播。

import Darwin
import Foundation

// MARK: - 结果收集

final class ProbeResult: @unchecked Sendable {
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var finished = false
    private(set) var ok = false
    private(set) var message = ""

    func finish(_ ok: Bool, _ message: String) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        self.ok = ok
        self.message = message
        lock.unlock()
        semaphore.signal()
    }

    func wait(_ seconds: Double) -> Bool {
        semaphore.wait(timeout: .now() + seconds) == .success
    }
}

// MARK: - 回显服务器

/// 本机 TCP 回显（BSD socket）。不用 NWListener：命令行工具里
/// `NWListener(using: .tcp, on: .any)` 在当前 macOS 上直接 failed(EINVAL)。
/// 收到什么原样发回，读到 EOF 后关写侧。
final class EchoServer: @unchecked Sendable {
    let port: UInt16
    private let listenFD: Int32

    init?() {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one,
                   socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                   socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bound = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 8) == 0 else {
            close(fd)
            return nil
        }

        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        guard named == 0 else {
            close(fd)
            return nil
        }

        listenFD = fd
        port = UInt16(bigEndian: addr.sin_port)
        DispatchQueue.global().async { [weak self] in self?.run() }
    }

    private func run() {
        while true {
            let client = accept(listenFD, nil, nil)
            guard client >= 0 else { return }
            var one: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one,
                       socklen_t(MemoryLayout<Int32>.size))
            var buffer = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let count = recv(client, &buffer, buffer.count, 0)
                if count <= 0 { break }
                var offset = 0
                while offset < count {
                    let sent = buffer.withUnsafeBytes { raw -> Int in
                        guard let base = raw.baseAddress else { return -1 }
                        return send(client, base.advanced(by: offset),
                                    count - offset, 0)
                    }
                    if sent <= 0 { break }
                    offset += sent
                }
            }
            shutdown(client, SHUT_WR)
            // 等对端读到 EOF；最多 2 秒，避免直接 close 触发 RST 丢回显。
            var timeout = timeval(tv_sec: 2, tv_usec: 0)
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                       socklen_t(MemoryLayout<timeval>.size))
            var drain = [UInt8](repeating: 0, count: 4096)
            while recv(client, &drain, drain.count, 0) > 0 {}
            close(client)
        }
    }

    deinit {
        close(listenFD)
    }
}

// MARK: - 用例

private func env(_ name: String) -> String {
    ProcessInfo.processInfo.environment[name] ?? ""
}

private func termDebug(_ message: String) {
    if !env("SSH_TERM_DEBUG").isEmpty {
        let ts = String(format: "%.3f", Date().timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1000))
        print("TERM-DEBUG [\(ts)] \(message)")
    }
}

private func makePayload(_ size: Int) -> Data {
    var data = Data(count: size)
    data.withUnsafeMutableBytes { raw in
        let bytes = raw.bindMemory(to: UInt8.self)
        for index in 0..<size {
            bytes[index] = UInt8((index &* 31 &+ 7) & 0xff)
        }
    }
    return data
}

private func baseConfig() -> [String: String] {
    [
        "server": env("SSH_SERVER"),
        "port": env("SSH_PORT"),
        "username": env("SSH_USER"),
    ]
}

private func readFile(_ path: String) -> String {
    (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
}

private func echoTest(name: String, config: [String: String],
                      echoPort: UInt16) -> Bool {
    let result = ProbeResult()
    let queue = DispatchQueue(label: "ssh-probe.dialer")
    let dialer = SSHDialer(name: name, config: config)
    let payload = makePayload(256 * 1024)

    dialer.connect(host: "127.0.0.1", port: echoPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            result.finish(false, "连接失败：\(error.localizedDescription)")
        case .success(let stream):
            let received = NSMutableData()
            var sendDone = false
            var receiveDone = false
            var finished = false

            func checkDone() {
                guard sendDone, receiveDone, !finished else { return }
                finished = true
                if received.isEqual(to: payload) {
                    result.finish(true, "")
                } else {
                    result.finish(false, "回显不一致：发出 \(payload.count) 字节，"
                        + "收到 \(received.length) 字节")
                }
            }

            stream.onFailure = { error in
                guard !finished else { return }
                finished = true
                result.finish(false, "连接中断：\(error.localizedDescription)")
            }

            func receiveNext() {
                stream.receive(maximumLength: 64 * 1024) { data, eof, error in
                    guard !finished else { return }
                    if let error {
                        finished = true
                        result.finish(false, "接收失败：\(error.localizedDescription)")
                        return
                    }
                    if let data { received.append(data) }
                    if eof {
                        receiveDone = true
                        checkDone()
                    } else {
                        receiveNext()
                    }
                }
            }
            receiveNext()

            let group = DispatchGroup()
            var sendError: Error?
            var offset = 0
            while offset < payload.count {
                let length = min(16 * 1024, payload.count - offset)
                // 故意传 startIndex != 0 的 Data 切片，覆盖发送队列按 startIndex+offset 切片。
                let chunk = payload[offset..<(offset + length)]
                offset += length
                group.enter()
                stream.send(chunk) { error in
                    if let error { sendError = error }
                    group.leave()
                }
            }
            group.notify(queue: queue) {
                guard !finished else { return }
                if let sendError {
                    finished = true
                    result.finish(false, "发送失败：\(sendError.localizedDescription)")
                    return
                }
                sendDone = true
                stream.finishSend()
                checkDone()
            }
        }
    }

    guard result.wait(30) else {
        return fail(name, "超时")
    }
    if !result.ok {
        return fail(name, result.message)
    }
    print("PASS  \(name)")
    return true
}

private func hostKeyMismatchTest(name: String, config: [String: String],
                                 echoPort: UInt16) -> Bool {
    let result = ProbeResult()
    let queue = DispatchQueue(label: "ssh-probe.negative")
    let dialer = SSHDialer(name: name, config: config)
    dialer.connect(host: "127.0.0.1", port: echoPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            let text = error.localizedDescription
            result.finish(text.contains("host key 不匹配"), text)
        case .success(let stream):
            stream.cancel()
            result.finish(false, "错误 host key 竟然连接成功")
        }
    }
    guard result.wait(20) else {
        return fail(name, "超时")
    }
    if !result.ok {
        return fail(name, result.message)
    }
    print("PASS  \(name)")
    return true
}

final class SinkSummaryServer: @unchecked Sendable {
    let port: UInt16
    private let listenFD: Int32

    init?() {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 8) == 0 else { close(fd); return nil }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard named == 0 else { close(fd); return nil }
        listenFD = fd
        port = UInt16(bigEndian: addr.sin_port)
        DispatchQueue.global().async { [weak self] in self?.run() }
    }

    private func run() {
        while true {
            let client = accept(listenFD, nil, nil)
            guard client >= 0 else { return }
            var one: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            var buf = [UInt8](repeating: 0, count: 64 * 1024)
            var total = 0
            while true {
                let n = recv(client, &buf, buf.count, 0)
                if n <= 0 { break }
                total += n
            }
            let reply = Data("OK:\(total)\n".utf8)
            _ = reply.withUnsafeBytes { raw in
                send(client, raw.baseAddress, raw.count, 0)
            }
            shutdown(client, SHUT_WR)
            close(client)
        }
    }

    deinit { close(listenFD) }
}

private func oneWayUploadTest(name: String, config: [String: String],
                              sinkPort: UInt16, totalBytes: Int) -> Bool {
    let result = ProbeResult()
    let queue = DispatchQueue(label: "ssh-probe.upload")
    let dialer = SSHDialer(name: name, config: config)
    let chunk = Data(repeating: 0x5A, count: 64 * 1024)

    dialer.connect(host: "127.0.0.1", port: sinkPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            result.finish(false, "connect 失败：\(error)")
        case .success(let stream):
            var sent = 0
            func sendNext() {
                if sent >= totalBytes {
                    stream.finishSend()
                    var reply = Data()
                    func readReply() {
                        stream.receive(maximumLength: 4096) { data, isEOF, error in
                            if let data, !data.isEmpty { reply.append(data) }
                            if let error {
                                stream.cancel()
                                result.finish(false, "读响应失败：\(error)")
                                return
                            }
                            if isEOF {
                                stream.cancel()
                                let text = String(decoding: reply, as: UTF8.self)
                                let expected = "OK:\(totalBytes)\n"
                                result.finish(text == expected, "got=\(text.debugDescription) expected=\(expected.debugDescription)")
                                return
                            }
                            readReply()
                        }
                    }
                    readReply()
                    return
                }
                let n = min(chunk.count, totalBytes - sent)
                let slice = n == chunk.count ? chunk : chunk.prefix(n)
                sent += n
                stream.send(slice) { error in
                    if let error {
                        stream.cancel()
                        result.finish(false, "send 失败：\(error)")
                        return
                    }
                    sendNext()
                }
            }
            sendNext()
        }
    }
    guard result.wait(30) else {
        return fail(name, "超时（可能触发 2MB 窗口死锁）")
    }
    if !result.ok {
        return fail(name, result.message)
    }
    print("PASS  \(name)")
    return true
}

private func fail(_ name: String, _ message: String) -> Bool {
    print("FAIL  \(name)：\(message)")
    return false
}

// MARK: - 协议级辅助与测试服务器

private func be32(_ value: UInt32) -> Data {
    var be = value.bigEndian
    return withUnsafeBytes(of: &be) { Data($0) }
}

private func writeAllFD(_ fd: Int32, _ data: Data) {
    var offset = 0
    while offset < data.count {
        let n = data.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.send(fd, base.advanced(by: offset), data.count - offset, 0)
        }
        if n > 0 {
            offset += n
        } else if n < 0 && errno == EINTR {
            continue
        } else {
            break
        }
    }
}

private func readExactlyFD(_ fd: Int32, _ count: Int) -> Data? {
    var out = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while out.count < count {
        let want = min(buf.count, count - out.count)
        let n = Darwin.recv(fd, &buf, want, 0)
        if n > 0 {
            out.append(contentsOf: buf[0..<n])
        } else if n < 0 && errno == EINTR {
            continue
        } else {
            return nil
        }
    }
    return out
}

private func readLineFD(_ fd: Int32) -> Data? {
    var out = Data()
    var byte: UInt8 = 0
    while out.count < 256 {
        let n = Darwin.recv(fd, &byte, 1, 0)
        if n == 1 {
            out.append(byte)
            if byte == 0x0A { return out }
        } else if n < 0 && errno == EINTR {
            continue
        } else {
            return nil
        }
    }
    return nil
}

private func readU32InData(_ data: Data) -> UInt32 {
    let base = data.startIndex
    return (UInt32(data[base]) << 24) | (UInt32(data[base + 1]) << 16)
        | (UInt32(data[base + 2]) << 8) | UInt32(data[base + 3])
}

private func sshFrameCleartext(_ payload: Data) -> Data {
    var padLen = 8 - ((4 + 1 + payload.count) % 8)
    if padLen < 4 { padLen += 8 }
    let pktLen = 1 + payload.count + padLen
    var out = Data()
    out.append(be32(UInt32(pktLen)))
    out.append(UInt8(padLen))
    out.append(payload)
    out.append(Data(count: padLen))
    return out
}

private func sshReadCleartextPacket(_ fd: Int32) -> Data? {
    guard let lenData = readExactlyFD(fd, 4) else { return nil }
    let pktLen = Int(readU32InData(lenData))
    guard pktLen >= 2, pktLen <= 350_000 else { return nil }
    guard let body = readExactlyFD(fd, pktLen) else { return nil }
    let padLen = Int(body[body.startIndex])
    guard padLen >= 4, padLen < pktLen else { return nil }
    return Data(body[(body.startIndex + 1)..<(body.startIndex + pktLen - padLen)])
}

private func pemDER(_ pem: String) -> Data? {
    let b64 = pem.split(whereSeparator: \.isNewline)
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty && !$0.hasPrefix("-----") }
        .joined()
    return Data(base64Encoded: b64)
}

private func pemWrap(_ der: Data) -> String {
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + der.base64EncodedString(options: .lineLength64Characters)
        + "\n-----END OPENSSH PRIVATE KEY-----"
}

private func openSSHKeyPEM(
    cipher: String, kdf: String, kdfOptions: Data,
    numKeys: UInt32, pubBlob: Data, privBlob: Data
) -> String {
    var w = SSHWriter()
    w.data.append(contentsOf: Data("openssh-key-v1\0".utf8))
    w.writeString(cipher)
    w.writeString(kdf)
    w.writeBytes(kdfOptions)
    w.writeUInt32(numKeys)
    w.writeBytes(pubBlob)
    w.writeBytes(privBlob)
    return pemWrap(w.data)
}

/// 只走 KEXINIT 阶段的脚本化服务端，用来验证 Strict KEX / EXT_INFO 时机与 host-key 算法协商。
final class ScriptedKexServer: @unchecked Sendable {
    enum Behavior {
        case strictViolationPreKexIgnore
        case strictViolationIgnore
        case strictViolationDebug
        case extInfoBeforeNewKeys
        case nonStrictIgnoreThenClose
        case hostKeyOnlySSHRSA
        case ctrWithoutSupportedMac
        case firstKexFollowsMismatch
    }

    let port: UInt16
    private let listenFD: Int32
    private let behavior: Behavior
    private let lock = NSLock()
    private var _clientKexList: [String] = []
    private var _sawECDHInit = false
    private let done = DispatchSemaphore(value: 0)
    private var worker: Thread?

    var clientKexList: [String] {
        lock.lock(); defer { lock.unlock() }
        return _clientKexList
    }

    var sawECDHInit: Bool {
        lock.lock(); defer { lock.unlock() }
        return _sawECDHInit
    }

    init?(behavior: Behavior) {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 4) == 0 else { close(fd); return nil }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        guard named == 0 else { close(fd); return nil }
        listenFD = fd
        port = UInt16(bigEndian: addr.sin_port)
        self.behavior = behavior
        // 独立线程而非全局队列：测试依赖 accept 及时执行，避免系统负载下被队列调度拖慢。
        let thread = Thread { [weak self] in self?.run() }
        worker = thread
        thread.start()
    }

    @discardableResult
    func waitDone(timeout: Double = 10) -> Bool {
        done.wait(timeout: .now() + timeout) == .success
    }

    private func markECDHInit() {
        lock.lock(); _sawECDHInit = true; lock.unlock()
    }

    private func run() {
        defer {
            close(listenFD)
            done.signal()
        }
        let client = accept(listenFD, nil, nil)
        guard client >= 0 else { return }
        defer { close(client) }
        var one: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        guard readLineFD(client) != nil else { return }
        writeAllFD(client, Data("SSH-2.0-ScriptedTest\r\n".utf8))
        if behavior == .strictViolationPreKexIgnore {
            writeAllFD(client, sshFrameCleartext(Data([2])))
        }
        guard let kexPacket = sshReadCleartextPacket(client), kexPacket.first == 20 else { return }

        var kr = SSHReader(kexPacket)
        _ = try? kr.readUInt8()
        _ = try? kr.readRaw(16)
        let clientKex = ((try? kr.readString()) ?? "").split(separator: ",").map(String.init)
        lock.lock(); _clientKexList = clientKex; lock.unlock()

        let strict = behavior == .strictViolationIgnore || behavior == .strictViolationDebug
            || behavior == .strictViolationPreKexIgnore
        var serverKex = ["curve25519-sha256"]
        if strict {
            serverKex.append("kex-strict-s-v00@openssh.com")
            serverKex.append("ext-info-s")
        }
        let serverHK: [String]
        switch behavior {
        case .hostKeyOnlySSHRSA:
            serverHK = ["ssh-rsa"]
        case .firstKexFollowsMismatch:
            // 服务端猜 rsa-sha2-256，客户端偏好 ssh-ed25519；首项不一致时必须丢弃猜测包。
            serverHK = ["rsa-sha2-256", "ssh-ed25519"]
        default:
            serverHK = ["ssh-ed25519"]
        }
        let serverCipher = behavior == .ctrWithoutSupportedMac ? "aes256-ctr" : "aes256-gcm@openssh.com"
        let serverMac = behavior == .ctrWithoutSupportedMac ? "hmac-md5" : "hmac-sha2-256"

        var kw = SSHWriter()
        kw.writeUInt8(20)
        kw.data.append(contentsOf: [UInt8](repeating: 0x5A, count: 16))
        kw.writeString(serverKex.joined(separator: ","))
        kw.writeString(serverHK.joined(separator: ","))
        kw.writeString(serverCipher)
        kw.writeString(serverCipher)
        kw.writeString(serverMac)
        kw.writeString(serverMac)
        kw.writeString("none")
        kw.writeString("none")
        kw.writeString("")
        kw.writeString("")
        kw.writeBool(behavior == .firstKexFollowsMismatch)
        kw.writeUInt32(0)
        writeAllFD(client, sshFrameCleartext(kw.data))

        switch behavior {
        case .strictViolationPreKexIgnore, .strictViolationIgnore:
            writeAllFD(client, sshFrameCleartext(Data([2])))
            drainUntilEOF(client)
        case .strictViolationDebug:
            var dw = SSHWriter()
            dw.writeUInt8(4)
            dw.writeBool(false)
            dw.writeString("debug")
            writeAllFD(client, sshFrameCleartext(dw.data))
            drainUntilEOF(client)
        case .extInfoBeforeNewKeys:
            if let pkt = sshReadCleartextPacket(client), pkt.first == 30 { markECDHInit() }
            var ew = SSHWriter()
            ew.writeUInt8(7)
            ew.writeUInt32(0)
            writeAllFD(client, sshFrameCleartext(ew.data))
            drainUntilEOF(client)
        case .nonStrictIgnoreThenClose:
            writeAllFD(client, sshFrameCleartext(Data([2])))
            if let pkt = sshReadCleartextPacket(client), pkt.first == 30 { markECDHInit() }
        case .hostKeyOnlySSHRSA, .ctrWithoutSupportedMac:
            if let pkt = sshReadCleartextPacket(client), pkt.first == 30 { markECDHInit() }
        case .firstKexFollowsMismatch:
            // 丢弃前发送一个非 31 的猜测包；客户端若未丢弃会把 "期望 SSH_MSG_KEX_ECDH_REPLY" 当报错。
            writeAllFD(client, sshFrameCleartext(Data([30])))
            if let pkt = sshReadCleartextPacket(client), pkt.first == 30 { markECDHInit() }
        }
    }

    private func drainUntilEOF(_ fd: Int32) {
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n > 0 { continue }
            if n < 0 && errno == EINTR { continue }
            return
        }
    }
}

/// 接受连接后立即关闭的目标服务（经 sshd direct-tcpip 触发 CHANNEL_EOF / CHANNEL_CLOSE）。
final class ClosingServer: @unchecked Sendable {
    let port: UInt16
    private let listenFD: Int32
    private var worker: Thread?

    init?() {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 8) == 0 else { close(fd); return nil }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        guard named == 0 else { close(fd); return nil }
        listenFD = fd
        port = UInt16(bigEndian: addr.sin_port)
        let thread = Thread { [weak self] in self?.run() }
        worker = thread
        thread.start()
    }

    private func run() {
        while true {
            let client = accept(listenFD, nil, nil)
            if client < 0 {
                if errno == EINTR { continue }
                return
            }
            var one: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            Darwin.shutdown(client, SHUT_RDWR)
            close(client)
        }
    }

    deinit { close(listenFD) }
}

// MARK: - 场景测试

private func expectConnectFailure(
    name: String, config: [String: String], targetPort: UInt16, expect: String
) -> Bool {
    let result = ProbeResult()
    let queue = DispatchQueue(label: "ssh-probe.expect-failure")
    let dialer = SSHDialer(name: name, config: config)
    dialer.connect(host: "127.0.0.1", port: targetPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            let text = error.localizedDescription
            result.finish(text.contains(expect), text)
        case .success(let stream):
            stream.cancel()
            result.finish(false, "预期连接失败但成功了")
        }
    }
    guard result.wait(20) else { return fail(name, "超时") }
    if !result.ok { return fail(name, "错误信息不符：\(result.message)") }
    print("PASS  \(name)")
    return true
}

private func checkTerminalState(_ stream: ProxyStream, _ result: ProbeResult) {
    termDebug("checkTerminalState start")
    let sendSem = DispatchSemaphore(value: 0)
    var sendError: Error?
    stream.send(Data([1, 2, 3])) { error in
        termDebug("send completion error=\(error?.localizedDescription ?? "nil")")
        sendError = error
        sendSem.signal()
    }
    guard sendSem.wait(timeout: .now() + 3) != .timedOut else {
        termDebug("send wait timed out")
        result.finish(false, "终态下 send 未立即返回")
        return
    }
    termDebug("send wait done")
    guard sendError != nil else {
        result.finish(false, "终态下 send 竟然成功")
        return
    }

    let recvSem = DispatchSemaphore(value: 0)
    var recvData: Data?
    var recvEOF = false
    var recvError: Error?
    stream.receive(maximumLength: 1024) { data, eof, error in
        termDebug("recv completion data=\(data?.count ?? -1) eof=\(eof) err=\(error?.localizedDescription ?? "nil")")
        recvData = data
        recvEOF = eof
        recvError = error
        recvSem.signal()
    }
    guard recvSem.wait(timeout: .now() + 3) != .timedOut else {
        termDebug("recv wait timed out")
        result.finish(false, "终态下 receive 未立即返回")
        return
    }
    termDebug("recv wait done")
    guard recvData == nil, recvEOF, recvError == nil else {
        result.finish(false, "终态下 receive 结果异常：data=\(recvData?.count ?? -1) eof=\(recvEOF) err=\(recvError?.localizedDescription ?? "nil")")
        return
    }
    result.finish(true, "")
}

private func terminalCloseTest(name: String, config: [String: String], targetPort: UInt16) -> Bool {
    let result = ProbeResult()
    let queue = DispatchQueue(label: "ssh-probe.terminal")
    let dialer = SSHDialer(name: name, config: config)
    termDebug("terminalCloseTest start")
    dialer.connect(host: "127.0.0.1", port: targetPort, queue: queue) { outcome in
        switch outcome {
        case .failure(let error):
            termDebug("connect failure: \(error.localizedDescription)")
            result.finish(false, "连接失败：\(error.localizedDescription)")
        case .success(let stream):
            termDebug("connect success")
            var attempts = 0
            func waitEOF() {
                termDebug("waitEOF receive (attempt \(attempts + 1))")
                stream.receive(maximumLength: 1024) { data, eof, error in
                    termDebug("waitEOF callback data=\(data?.count ?? -1) eof=\(eof) err=\(error?.localizedDescription ?? "nil")")
                    if let error {
                        result.finish(false, "等待 EOF 失败：\(error.localizedDescription)")
                        return
                    }
                    if eof {
                        // 对端 EOF 只是半关闭；回送本端 EOF 后 sshd 才会发送 CHANNEL_CLOSE。
                        termDebug("got EOF, finishSend + schedule check")
                        stream.finishSend()
                        DispatchQueue.global().asyncAfter(deadline: .now() + 0.4) {
                            checkTerminalState(stream, result)
                        }
                        return
                    }
                    _ = data
                    attempts += 1
                    if attempts > 16 {
                        termDebug("too many non-EOF receives")
                        result.finish(false, "服务端关闭后未收到 EOF")
                    } else {
                        waitEOF()
                    }
                }
            }
            waitEOF()
        }
    }
    guard result.wait(20) else {
        termDebug("terminalCloseTest OUTER TIMEOUT")
        return fail(name, "超时")
    }
    if !result.ok { return fail(name, result.message) }
    print("PASS  \(name)")
    return true
}

private func unusedLocalPort() -> UInt16? {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
    let bound = withUnsafePointer(to: &addr) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0 else { return nil }
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let named = withUnsafeMutablePointer(to: &addr) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &length)
        }
    }
    guard named == 0 else { return nil }
    return UInt16(bigEndian: addr.sin_port)
}

private final class LateErrorBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Error?
    func set(_ error: Error?) {
        lock.lock(); stored = error; lock.unlock()
    }
    var value: Error? {
        lock.lock(); defer { lock.unlock() }
        return stored
    }
}

private func terminalLateFailureTest() -> Bool {
    let name = "SSHClient：失败终态下 send/receive 立即报错且 onFailure 晚注册补报"
    guard let port = unusedLocalPort() else { return fail(name, "无法获取空闲端口") }
    let client = SSHClient(
        server: "127.0.0.1", port: port, username: "u", password: "p",
        privateKey: nil, passphrase: nil, hostKeys: nil, hostKeyAlgorithms: nil,
        skipVerify: true, connectTimeout: 2
    )
    let connectSem = DispatchSemaphore(value: 0)
    let connectBox = LateErrorBox()
    client.connect(toHost: "127.0.0.1", port: 1) { error in
        connectBox.set(error)
        connectSem.signal()
    }
    guard connectSem.wait(timeout: .now() + 5) != .timedOut, connectBox.value != nil else {
        return fail(name, "连接本应快速失败")
    }

    let sendSem = DispatchSemaphore(value: 0)
    var sendError: Error?
    client.send(Data([1, 2, 3])) { error in
        sendError = error
        sendSem.signal()
    }
    guard sendSem.wait(timeout: .now() + 2) != .timedOut, sendError != nil else {
        return fail(name, "终态下 send 未立即报错")
    }

    let recvSem = DispatchSemaphore(value: 0)
    var recvError: Error?
    client.receive(withMaximumLength: 1024) { _, _, error in
        recvError = error
        recvSem.signal()
    }
    guard recvSem.wait(timeout: .now() + 2) != .timedOut, recvError != nil else {
        return fail(name, "终态下 receive 未立即报错")
    }

    let failSem = DispatchSemaphore(value: 0)
    var lateError: Error?
    client.onFailure = { error in
        lateError = error
        failSem.signal()
    }
    guard failSem.wait(timeout: .now() + 2) != .timedOut, lateError != nil else {
        return fail(name, "onFailure 晚注册未补报")
    }
    print("PASS  \(name)")
    return true
}

/// 方案 B 边缘：直连构造 SSHClient 且 hostKeys 全为空白元素、skipVerify=false，
/// 必须在握手入口按「未配置 host-key」拒绝，不得放行。
private func directBlankHostKeyTest() -> Bool {
    let name = "SSHClient：hostKeys 全空白元素默认拒绝"
    guard let port = UInt16(env("SSH_PORT")) else { return fail(name, "缺少 SSH_PORT") }
    let client = SSHClient(
        server: "127.0.0.1", port: port, username: "u", password: "p",
        privateKey: nil, passphrase: nil, hostKeys: ["   ", ""], hostKeyAlgorithms: nil,
        skipVerify: false, connectTimeout: 2
    )
    let sem = DispatchSemaphore(value: 0)
    let box = LateErrorBox()
    client.connect(toHost: "127.0.0.1", port: 1) { error in
        box.set(error)
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 5) != .timedOut, let error = box.value else {
        return fail(name, "连接未在超时内返回错误")
    }
    let text = error.localizedDescription
    guard text.contains("host-key") else {
        return fail(name, "错误信息不符：\(text)")
    }
    print("PASS  \(name)")
    return true
}

private func verifyCase(
    name: String, keyFile: String, signAlg: String, negotiated: String, expectPass: Bool
) -> Bool {
    do {
        let key = try SSHKeyParser.parse(pem: readFile(keyFile), passphrase: nil)
        let exchangeHash = Data("host-key-binding-test".utf8)
        let signature = try key.sign(exchangeHash, algorithm: signAlg)
        do {
            try SSHHostKeyVerifier.verify(
                hostKeyBlob: key.publicKeyBlob,
                signatureBlob: signature,
                exchangeHash: exchangeHash,
                negotiatedAlgorithm: negotiated
            )
            if expectPass {
                print("PASS  \(name)")
                return true
            }
            return fail(name, "预期验签失败但通过了")
        } catch {
            if expectPass { return fail(name, "验签失败：\(error.localizedDescription)") }
            print("PASS  \(name)")
            return true
        }
    } catch {
        return fail(name, "准备密钥失败：\(error.localizedDescription)")
    }
}

private func hostKeyBindingTests() -> Bool {
    let ed = env("SSH_HOST_ED25519_FILE")
    let rsa = env("SSH_HOST_RSA_FILE")
    let ecdsa = env("SSH_HOST_ECDSA_FILE")
    var ok = true
    ok = verifyCase(name: "host key：Ed25519 算法绑定通过",
                    keyFile: ed, signAlg: "ssh-ed25519", negotiated: "ssh-ed25519", expectPass: true) && ok
    ok = verifyCase(name: "host key：Ed25519 签名不能冒充 RSA 协商算法",
                    keyFile: ed, signAlg: "ssh-ed25519", negotiated: "rsa-sha2-256", expectPass: false) && ok
    ok = verifyCase(name: "host key：RSA rsa-sha2-256 绑定通过",
                    keyFile: rsa, signAlg: "rsa-sha2-256", negotiated: "rsa-sha2-256", expectPass: true) && ok
    ok = verifyCase(name: "host key：ssh-rsa 签名不能降级 rsa-sha2-256",
                    keyFile: rsa, signAlg: "ssh-rsa", negotiated: "rsa-sha2-256", expectPass: false) && ok
    ok = verifyCase(name: "host key：rsa-sha2-512 签名不能冒充 rsa-sha2-256",
                    keyFile: rsa, signAlg: "rsa-sha2-512", negotiated: "rsa-sha2-256", expectPass: false) && ok
    ok = verifyCase(name: "host key：rsa-sha2-256 签名不能冒充 ssh-rsa",
                    keyFile: rsa, signAlg: "rsa-sha2-256", negotiated: "ssh-rsa", expectPass: false) && ok
    ok = verifyCase(name: "host key：ECDSA 算法绑定通过",
                    keyFile: ecdsa, signAlg: "ecdsa-sha2-nistp256",
                    negotiated: "ecdsa-sha2-nistp256", expectPass: true) && ok
    ok = verifyCase(name: "host key：ECDSA P-256 签名不能冒充 P-384",
                    keyFile: ecdsa, signAlg: "ecdsa-sha2-nistp256",
                    negotiated: "ecdsa-sha2-nistp384", expectPass: false) && ok

    // ECDSA 超长坐标（33 字节非零 r）必须拒绝，不能截断后通过。
    do {
        let key = try SSHKeyParser.parse(pem: readFile(ecdsa), passphrase: nil)
        let exchangeHash = Data("host-key-binding-test".utf8)
        let signature = try key.sign(exchangeHash, algorithm: "ecdsa-sha2-nistp256")
        var sr = SSHReader(signature)
        let alg = try sr.readString()
        let sigBytes = try sr.readBytes()
        var rr = SSHReader(sigBytes)
        let r = try rr.readBytes()
        let s = try rr.readBytes()
        var badInner = SSHWriter()
        badInner.writeMPInt(Data([0x01]) + Data(r))
        badInner.writeMPInt(s)
        var badBlob = SSHWriter()
        badBlob.writeString(alg)
        badBlob.writeBytes(badInner.data)
        do {
            try SSHHostKeyVerifier.verify(
                hostKeyBlob: key.publicKeyBlob,
                signatureBlob: badBlob.data,
                exchangeHash: exchangeHash,
                negotiatedAlgorithm: "ecdsa-sha2-nistp256"
            )
            ok = fail("host key：ECDSA 超长坐标拒绝", "超长坐标被截断后通过了验签") && ok
        } catch {
            let text = error.localizedDescription
            if text.contains("过长") || text.contains("超长") {
                print("PASS  host key：ECDSA 超长坐标拒绝")
            } else {
                ok = fail("host key：ECDSA 超长坐标拒绝", "错误信息不符：\(text)") && ok
            }
        }
    } catch {
        ok = fail("host key：ECDSA 超长坐标拒绝", "准备密钥失败：\(error.localizedDescription)") && ok
    }

    // RSA 超长模数（2049 字节）在导入 SecKey 前必须拒绝。
    var keyBlob = SSHWriter()
    keyBlob.writeString("ssh-rsa")
    keyBlob.writeBytes(Data([0x01, 0x00, 0x01]))
    keyBlob.writeBytes(Data(repeating: 0x7F, count: 2049))
    var sigBlob = SSHWriter()
    sigBlob.writeString("rsa-sha2-256")
    sigBlob.writeBytes(Data(repeating: 0x11, count: 256))
    do {
        try SSHHostKeyVerifier.verify(
            hostKeyBlob: keyBlob.data,
            signatureBlob: sigBlob.data,
            exchangeHash: Data("x".utf8),
            negotiatedAlgorithm: "rsa-sha2-256"
        )
        ok = fail("host key：RSA 超长模数拒绝", "未拒绝") && ok
    } catch {
        let text = error.localizedDescription
        if text.contains("过长") {
            print("PASS  host key：RSA 超长模数拒绝")
        } else {
            ok = fail("host key：RSA 超长模数拒绝", "错误信息不符：\(text)") && ok
        }
    }
    return ok
}

private func expectParseFailure(name: String, pem: String, passphrase: String? = nil, expect: String) -> Bool {
    do {
        _ = try SSHKeyParser.parse(pem: pem, passphrase: passphrase)
        return fail(name, "预期解析失败但成功了")
    } catch {
        let text = error.localizedDescription
        guard text.contains(expect) else { return fail(name, "错误信息不符：\(text)") }
        print("PASS  \(name)")
        return true
    }
}

private func parserHardeningTests() -> Bool {
    var ok = true

    // numKeys 必须为 1
    let multiKeyPEM = openSSHKeyPEM(
        cipher: "none", kdf: "none", kdfOptions: Data(),
        numKeys: 2, pubBlob: Data(), privBlob: Data()
    )
    ok = expectParseFailure(name: "SSHKeyParser：拒绝 numKeys != 1", pem: multiKeyPEM,
                            expect: "私钥数量必须为 1") && ok

    // bcrypt rounds > 1_000_000 在派生前拒绝
    var kdfOptions = SSHWriter()
    kdfOptions.writeBytes(Data(repeating: 0x22, count: 16))
    kdfOptions.writeUInt32(1_000_001)
    let hugeRoundsPEM = openSSHKeyPEM(
        cipher: "aes256-ctr", kdf: "bcrypt", kdfOptions: kdfOptions.data,
        numKeys: 1, pubBlob: Data(), privBlob: Data(count: 32)
    )
    ok = expectParseFailure(name: "SSHKeyParser：bcrypt rounds 上限", pem: hugeRoundsPEM,
                            passphrase: "pw", expect: "bcrypt rounds") && ok

    func rsaPrivatePEM(n: Data, e: Data, d: Data, p: Data, q: Data) -> String {
        var pr = SSHWriter()
        pr.writeUInt32(0x1111_1111)
        pr.writeUInt32(0x1111_1111)
        pr.writeString("ssh-rsa")
        pr.writeBytes(n)
        pr.writeBytes(e)
        pr.writeBytes(d)
        pr.writeBytes(Data([1])) // iqmp
        pr.writeBytes(p)
        pr.writeBytes(q)
        return openSSHKeyPEM(
            cipher: "none", kdf: "none", kdfOptions: Data(),
            numKeys: 1, pubBlob: Data(), privBlob: pr.data
        )
    }

    let badPQPEM = rsaPrivatePEM(
        n: Data(repeating: 0xFF, count: 256), e: Data([0x01, 0x00, 0x01]),
        d: Data(repeating: 0x33, count: 256), p: Data([0x01]), q: Data([0x03])
    )
    ok = expectParseFailure(name: "SSHKeyParser：RSA p/q < 2 拒绝", pem: badPQPEM,
                            expect: "p/q") && ok

    let zeroModulusPEM = rsaPrivatePEM(
        n: Data([0x00]), e: Data([0x01, 0x00, 0x01]),
        d: Data([0x33]), p: Data([0x03]), q: Data([0x05])
    )
    ok = expectParseFailure(name: "SSHKeyParser：RSA 零模数拒绝", pem: zeroModulusPEM,
                            expect: "模数为零") && ok

    // AES-GCM 私钥：tag 后出现尾随字节必须拒绝。
    if let der = pemDER(readFile(env("SSH_GCM_KEY_FILE"))) {
        var withTrailing = der
        withTrailing.append(0x00)
        ok = expectParseFailure(name: "SSHKeyParser：GCM 私钥尾随字节拒绝",
                                pem: pemWrap(withTrailing),
                                passphrase: env("SSH_PASSPHRASE"),
                                expect: "尾随数据") && ok
    } else {
        ok = fail("SSHKeyParser：GCM 私钥尾随字节拒绝", "缺少 SSH_GCM_KEY_FILE") && ok
    }

    return ok
}

private func kbdRoundTripTest() -> Bool {
    let name = "SSHTransport：keyboard-interactive 解析提示并应答"
    var fds: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { return fail(name, "socketpair 失败") }
    defer { close(fds[0]); close(fds[1]) }

    let password = "s3cret"
    var info = SSHWriter()
    info.writeUInt8(60)
    info.writeString("name")
    info.writeString("instruction")
    info.writeString("")
    info.writeUInt32(2)
    info.writeString("Password:")
    info.writeBool(false)
    info.writeString("OTP:")
    info.writeBool(true)
    writeAllFD(fds[1], sshFrameCleartext(info.data) + sshFrameCleartext(Data([52])))

    let transport = SSHTransport(
        fd: fds[0],
        deadline: Date().timeIntervalSinceReferenceDate + 5,
        isCancelled: { false }
    )
    do {
        let ok = try transport.tryKeyboardInteractiveAuth(username: "u", password: password)
        guard ok else { return fail(name, "返回 false") }
        guard let req = sshReadCleartextPacket(fds[1]), req.first == 50 else {
            return fail(name, "未收到 USERAUTH_REQUEST")
        }
        guard let resp = sshReadCleartextPacket(fds[1]), resp.first == 61 else {
            return fail(name, "未收到 INFO_RESPONSE")
        }
        var r = SSHReader(resp)
        _ = try r.readUInt8()
        let count = try r.readUInt32()
        guard count == 2 else { return fail(name, "应答提示数 \(count) 不符") }
        for _ in 0..<2 {
            guard (try r.readString()) == password else { return fail(name, "应答口令不符") }
        }
        print("PASS  \(name)")
        return true
    } catch {
        return fail(name, "抛出错误：\(error.localizedDescription)")
    }
}

private func kbdLimitTest(name: String, prompts: Int, rounds: Int, expect: String) -> Bool {
    var fds: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { return fail(name, "socketpair 失败") }
    defer { close(fds[0]); close(fds[1]) }

    var serverData = Data()
    for _ in 0..<rounds {
        var info = SSHWriter()
        info.writeUInt8(60)
        info.writeString("n")
        info.writeString("i")
        info.writeString("")
        info.writeUInt32(UInt32(prompts))
        for _ in 0..<prompts {
            info.writeString("p")
            info.writeBool(false)
        }
        serverData.append(sshFrameCleartext(info.data))
    }
    writeAllFD(fds[1], serverData)
    let transport = SSHTransport(
        fd: fds[0],
        deadline: Date().timeIntervalSinceReferenceDate + 5,
        isCancelled: { false }
    )
    do {
        _ = try transport.tryKeyboardInteractiveAuth(username: "u", password: "p")
        return fail(name, "预期失败但成功了")
    } catch {
        let text = error.localizedDescription
        guard text.contains(expect) else { return fail(name, "错误信息不符：\(text)") }
        print("PASS  \(name)")
        return true
    }
}

private func requestMethod(_ packet: Data?) -> String {
    guard let packet else { return "" }
    var r = SSHReader(packet)
    _ = try? r.readUInt8()
    _ = try? r.readString() // username
    _ = try? r.readString() // service
    return (try? r.readString()) ?? ""
}

private func authFailureHandlingTests() -> Bool {
    var ok = true
    let edKey = readFile(env("SSH_KEY_FILE"))

    // 1) publickey 被拒后，按 USERAUTH_FAILURE 的 can-continue 列表回退到 password。
    do {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            return fail("SSHTransport：认证失败回退", "socketpair 失败")
        }
        defer { close(fds[0]); close(fds[1]) }
        var failure = SSHWriter()
        failure.writeUInt8(51)
        failure.writeString("publickey,password")
        failure.writeBool(false)
        writeAllFD(fds[1], sshFrameCleartext(Data([6]))
            + sshFrameCleartext(failure.data)
            + sshFrameCleartext(Data([52])))
        let transport = SSHTransport(
            fd: fds[0], deadline: Date().timeIntervalSinceReferenceDate + 5,
            isCancelled: { false }
        )
        do {
            try transport.authenticate(username: "u", password: "pw",
                                       privateKeyPEM: edKey, passphrase: nil)
            let service = sshReadCleartextPacket(fds[1])
            let pubReq = sshReadCleartextPacket(fds[1])
            let pwdReq = sshReadCleartextPacket(fds[1])
            let serviceType = service?.first
            if serviceType == 5, requestMethod(pubReq) == "publickey",
               requestMethod(pwdReq) == "password" {
                print("PASS  SSHTransport：publickey 被拒后按 USERAUTH_FAILURE 回退 password")
            } else {
                ok = fail("SSHTransport：publickey 被拒后回退 password",
                          "serviceType=\(String(describing: serviceType)) pub=\(requestMethod(pubReq)) pwd=\(requestMethod(pwdReq))") && ok
            }
        } catch {
            ok = fail("SSHTransport：publickey 被拒后回退 password",
                      "认证失败：\(error.localizedDescription)") && ok
        }
    }

    // 2) 服务端只允许 publickey 时，不得再发送 keyboard-interactive 请求。
    do {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            return fail("SSHTransport：USERAUTH_FAILURE 方法限制", "socketpair 失败")
        }
        defer { close(fds[0]); close(fds[1]) }
        var failure = SSHWriter()
        failure.writeUInt8(51)
        failure.writeString("publickey")
        failure.writeBool(false)
        writeAllFD(fds[1], sshFrameCleartext(Data([6])) + sshFrameCleartext(failure.data))
        let transport = SSHTransport(
            fd: fds[0], deadline: Date().timeIntervalSinceReferenceDate + 5,
            isCancelled: { false }
        )
        do {
            try transport.authenticate(username: "u", password: "pw",
                                       privateKeyPEM: nil, passphrase: nil)
            ok = fail("SSHTransport：USERAUTH_FAILURE 方法限制", "预期认证失败但成功了") && ok
        } catch {
            let service = sshReadCleartextPacket(fds[1])
            let pwdReq = sshReadCleartextPacket(fds[1])
            var pfd = pollfd(fd: fds[1], events: Int16(POLLIN), revents: 0)
            let hasMore = Darwin.poll(&pfd, 1, 200) > 0
            let text = error.localizedDescription
            if service?.first == 5, requestMethod(pwdReq) == "password",
               !hasMore, text.contains("认证失败") {
                print("PASS  SSHTransport：USERAUTH_FAILURE 方法限制（只尝试 password）")
            } else {
                ok = fail("SSHTransport：USERAUTH_FAILURE 方法限制",
                          "hasMore=\(hasMore) pwd=\(requestMethod(pwdReq)) err=\(text)") && ok
            }
        }
    }

    // 3) 传输层断开必须作为传输错误上抛，不能当成认证拒绝去回退口令。
    do {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            return fail("SSHTransport：传输错误不当作认证拒绝", "socketpair 失败")
        }
        defer { close(fds[0]); close(fds[1]) }
        var disconnect = SSHWriter()
        disconnect.writeUInt8(1)
        disconnect.writeUInt32(11)
        disconnect.writeString("bye")
        disconnect.writeString("")
        writeAllFD(fds[1], sshFrameCleartext(Data([6])) + sshFrameCleartext(disconnect.data))
        let transport = SSHTransport(
            fd: fds[0], deadline: Date().timeIntervalSinceReferenceDate + 5,
            isCancelled: { false }
        )
        do {
            try transport.authenticate(username: "u", password: "pw",
                                       privateKeyPEM: edKey, passphrase: nil)
            ok = fail("SSHTransport：传输错误不当作认证拒绝", "预期失败但成功了") && ok
        } catch {
            let service = sshReadCleartextPacket(fds[1])
            let pubReq = sshReadCleartextPacket(fds[1])
            var pfd = pollfd(fd: fds[1], events: Int16(POLLIN), revents: 0)
            let hasMore = Darwin.poll(&pfd, 1, 200) > 0
            let text = error.localizedDescription
            if service?.first == 5, requestMethod(pubReq) == "publickey",
               !hasMore, text.contains("断开") {
                print("PASS  SSHTransport：服务端 DISCONNECT 直接上抛，不回退口令")
            } else {
                ok = fail("SSHTransport：传输错误不当作认证拒绝",
                          "hasMore=\(hasMore) pub=\(requestMethod(pubReq)) err=\(text)") && ok
            }
        }
    }

    return ok
}

private func scriptedKexTests() -> Bool {
    var ok = true
    let key = readFile(env("SSH_KEY_FILE"))
    func config(_ port: UInt16, extra: [String: String] = [:]) -> [String: String] {
        var cfg = baseConfig()
        cfg["port"] = "\(port)"
        cfg["private-key"] = key
        cfg["skipVerify"] = "true"
        for (k, v) in extra { cfg[k] = v }
        return cfg
    }

    // 1. Strict KEX：NEWKEYS 前收到 IGNORE 断开，并校验客户端 KEXINIT 携带 strict-c / ext-info-c。
    if let server = ScriptedKexServer(behavior: .strictViolationIgnore) {
        ok = expectConnectFailure(name: "Strict KEX：NEWKEYS 前 IGNORE 断开",
                                  config: config(server.port), targetPort: server.port,
                                  expect: "Strict KEX") && ok
        _ = server.waitDone()
        let kex = server.clientKexList
        if kex.contains("kex-strict-c-v00@openssh.com") && kex.contains("ext-info-c") {
            print("PASS  客户端 KEXINIT 携带 kex-strict-c 与 ext-info-c")
        } else {
            ok = fail("客户端 KEXINIT 算法列表", kex.joined(separator: ",")) && ok
        }
    } else {
        ok = fail("ScriptedKexServer(strictIgnore)", "启动失败") && ok
    }

    // 1b. Strict KEX：KEXINIT 之前收到 IGNORE 也必须在协商出 strict 后断开。
    if let server = ScriptedKexServer(behavior: .strictViolationPreKexIgnore) {
        ok = expectConnectFailure(name: "Strict KEX：KEXINIT 前 IGNORE 断开",
                                  config: config(server.port), targetPort: server.port,
                                  expect: "Strict KEX") && ok
        _ = server.waitDone()
    } else {
        ok = fail("ScriptedKexServer(strictPreKexIgnore)", "启动失败") && ok
    }

    // 2. Strict KEX：NEWKEYS 前收到 DEBUG 断开。
    if let server = ScriptedKexServer(behavior: .strictViolationDebug) {
        ok = expectConnectFailure(name: "Strict KEX：NEWKEYS 前 DEBUG 断开",
                                  config: config(server.port), targetPort: server.port,
                                  expect: "Strict KEX") && ok
        _ = server.waitDone()
    } else {
        ok = fail("ScriptedKexServer(strictDebug)", "启动失败") && ok
    }

    // 3. 非 Strict 服务端发送 EXT_INFO 时也必须在 NEWKEYS 前拒绝（防 server-sig-algs 注入降级）。
    if let server = ScriptedKexServer(behavior: .extInfoBeforeNewKeys) {
        ok = expectConnectFailure(name: "EXT_INFO：NEWKEYS 前收到即断开",
                                  config: config(server.port), targetPort: server.port,
                                  expect: "EXT_INFO") && ok
        _ = server.waitDone()
        if server.sawECDHInit {
            print("PASS  EXT_INFO 测试：客户端已进入 ECDH 阶段后才拒绝")
        } else {
            ok = fail("EXT_INFO：NEWKEYS 前收到即断开", "服务端未收到 KEX_ECDH_INIT") && ok
        }
    } else {
        ok = fail("ScriptedKexServer(extInfo)", "启动失败") && ok
    }

    // 4. 未协商 Strict KEX 时，IGNORE 必须被容忍，客户端继续发送 KEX_ECDH_INIT。
    if let server = ScriptedKexServer(behavior: .nonStrictIgnoreThenClose) {
        let result = ProbeResult()
        let queue = DispatchQueue(label: "ssh-probe.nonstrict")
        let dialer = SSHDialer(name: "non-strict-ignore", config: config(server.port))
        dialer.connect(host: "127.0.0.1", port: server.port, queue: queue) { outcome in
            switch outcome {
            case .failure(let error):
                let text = error.localizedDescription
                result.finish(!text.contains("Strict KEX"), text)
            case .success(let stream):
                stream.cancel()
                result.finish(false, "不应连接成功")
            }
        }
        _ = result.wait(20)
        _ = server.waitDone()
        if result.ok && server.sawECDHInit {
            print("PASS  非 Strict 服务端 IGNORE 被容忍且继续 KEX")
        } else {
            ok = fail("非 Strict 服务端 IGNORE 被容忍", "\(result.message)；sawECDHInit=\(server.sawECDHInit)") && ok
        }
    } else {
        ok = fail("ScriptedKexServer(nonStrict)", "启动失败") && ok
    }

    // 5. 默认 host-key 算法列表不含 ssh-rsa：服务端只提供 ssh-rsa 时拒绝协商。
    if let server = ScriptedKexServer(behavior: .hostKeyOnlySSHRSA) {
        ok = expectConnectFailure(name: "host key：默认列表拒绝 ssh-rsa",
                                  config: config(server.port), targetPort: server.port,
                                  expect: "host-key") && ok
        _ = server.waitDone()
        if !server.sawECDHInit {
            print("PASS  host key：默认列表不与仅 ssh-rsa 的服务端继续 ECDH")
        } else {
            ok = fail("host key：默认列表拒绝 ssh-rsa", "客户端仍发送了 KEX_ECDH_INIT") && ok
        }
    } else {
        ok = fail("ScriptedKexServer(sshRSA)", "启动失败") && ok
    }

    // 6. 显式配置 host-key-algorithms=ssh-rsa 时才允许继续协商。
    if let server = ScriptedKexServer(behavior: .hostKeyOnlySSHRSA) {
        let result = ProbeResult()
        let queue = DispatchQueue(label: "ssh-probe.ssh-rsa-explicit")
        let dialer = SSHDialer(name: "explicit-ssh-rsa",
                               config: config(server.port, extra: ["host-key-algorithms": "ssh-rsa"]))
        dialer.connect(host: "127.0.0.1", port: server.port, queue: queue) { outcome in
            switch outcome {
            case .failure(let error):
                // 服务端在收到 KEX_ECDH_INIT 后关闭，连接失败属预期；关键是客户端已进入 ECDH。
                result.finish(!error.localizedDescription.contains("无法协商 host-key 算法"),
                              error.localizedDescription)
            case .success(let stream):
                stream.cancel()
                result.finish(false, "不应连接成功")
            }
        }
        _ = result.wait(20)
        _ = server.waitDone()
        if result.ok && server.sawECDHInit {
            print("PASS  host key：显式 host-key-algorithms=ssh-rsa 允许协商")
        } else {
            ok = fail("host key：显式 ssh-rsa 允许协商",
                      "\(result.message)；sawECDHInit=\(server.sawECDHInit)") && ok
        }
    } else {
        ok = fail("ScriptedKexServer(sshRSA-explicit)", "启动失败") && ok
    }

    // 7. AES-CTR 但服务端没有双方都支持的 MAC：拒绝握手。
    if let server = ScriptedKexServer(behavior: .ctrWithoutSupportedMac) {
        ok = expectConnectFailure(name: "AES-CTR：无匹配 MAC 时拒绝握手",
                                  config: config(server.port), targetPort: server.port,
                                  expect: "AES-CTR") && ok
        _ = server.waitDone()
    } else {
        ok = fail("ScriptedKexServer(ctrNoMac)", "启动失败") && ok
    }

    // 8. first_kex_packet_follows：服务端猜测与协商结果不同，客户端必须丢弃猜测包后继续。
    if let server = ScriptedKexServer(behavior: .firstKexFollowsMismatch) {
        ok = expectConnectFailure(name: "first_kex_packet_follows：host key 猜测不一致时丢弃猜测包",
                                  config: config(server.port), targetPort: server.port,
                                  expect: "提前关闭") && ok
        _ = server.waitDone()
        if server.sawECDHInit {
            print("PASS  first_kex_packet_follows：客户端丢弃猜测包后继续发送 KEX_ECDH_INIT")
        } else {
            ok = fail("first_kex_packet_follows：host key 猜测不一致时丢弃猜测包", "客户端未进入 ECDH 阶段") && ok
        }
    } else {
        ok = fail("ScriptedKexServer(firstKexFollows)", "启动失败") && ok
    }

    return ok
}

// MARK: - main

@main
struct SSHStreamProbe {
    static func main() {
        let key = readFile(env("SSH_KEY_FILE"))
        let passKey = readFile(env("SSH_PASS_KEY_FILE"))
        guard !key.isEmpty, !passKey.isEmpty else {
            print("缺少 SSH_KEY_FILE / SSH_PASS_KEY_FILE")
            exit(2)
        }
        guard let echo = EchoServer() else {
            print("回显服务器启动失败")
            exit(2)
        }

        var ok = true
        func config(key: String, passphrase: String? = nil,
                    hostKey: String, port: String? = nil) -> [String: String] {
            var cfg = baseConfig()
            if let port { cfg["port"] = port }
            cfg["private-key"] = key
            if let passphrase { cfg["private-key-passphrase"] = passphrase }
            cfg["host-key"] = hostKey
            return cfg
        }

        ok = echoTest(name: "SSHDialer：私钥认证 + 256KB 回显 + 半关闭",
                      config: config(key: key, hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHDialer：host-key 裸 base64 pin",
                      config: config(key: key, hostKey: env("SSH_HOST_KEY_BASE64")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHDialer：带口令私钥",
                      config: config(key: passKey,
                                     passphrase: env("SSH_PASSPHRASE"),
                                     hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = hostKeyMismatchTest(
            name: "SSHDialer：host-key 不匹配（负向）",
            config: config(key: key, hostKey: env("SSH_WRONG_HOST_KEY")),
            echoPort: echo.port) && ok

        // T-34: private-key 文件路径认证
        ok = echoTest(name: "SSHDialer：private-key 文件路径认证",
                      config: config(key: env("SSH_KEY_FILE"), hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok

        // T-34: >4MB 单向上传（突破 2MB 通道窗口不死锁）+ 短响应立关不截断
        if let sink = SinkSummaryServer() {
            ok = oneWayUploadTest(name: "SSHDialer：4.5MB 单向上传 + 短响应立关不截断",
                                  config: config(key: key, hostKey: env("SSH_HOST_KEY")),
                                  sinkPort: sink.port,
                                  totalBytes: 4_500_000) && ok
        } else {
            ok = fail("SinkSummaryServer", "启动失败") && ok
        }

        // T-34: SSHDialer.supports() 校验
        if SSHDialer.supports(config: config(key: env("SSH_KEY_FILE"), hostKey: env("SSH_HOST_KEY")), maps: [:])
            && !SSHDialer.supports(config: ["server": "127.0.0.1", "port": "22", "username": "u"], maps: [:]) {
            print("PASS  SSHDialer.supports() 校验")
        } else {
            ok = fail("SSHDialer.supports()", "校验不符合预期") && ok
        }

        // B2-S2 方案 B：默认 fail-closed，仅 skipVerify 显式放行空 host-key。
        var noHostKey = baseConfig()
        noHostKey["private-key"] = key
        ok = expectConnectFailure(name: "SSHDialer：空 host-key 默认拒绝",
                                  config: noHostKey, targetPort: echo.port,
                                  expect: "host-key") && ok
        if SSHDialer.supports(config: noHostKey, maps: [:]) {
            print("PASS  SSHDialer.supports() 放行空 host-key 节点（拨号期明确拒绝）")
        } else {
            ok = fail("SSHDialer.supports() 空 host-key", "supports 直接返回 false，用户看不到缺 host-key 的明确提示") && ok
        }
        var skipEmpty = noHostKey
        skipEmpty["skipVerify"] = "true"
        ok = echoTest(name: "SSHDialer：skipVerify 显式放行空 host-key",
                      config: skipEmpty, echoPort: echo.port) && ok
        var skipWrong = config(key: key, hostKey: env("SSH_WRONG_HOST_KEY"))
        skipWrong["skipVerify"] = "true"
        ok = echoTest(name: "SSHDialer：skipVerify 跳过不匹配的 host-key",
                      config: skipWrong, echoPort: echo.port) && ok

        // 方案 B 边缘：host-key 全为空白/空元素与直连构造全空白数组同样默认拒绝。
        ok = expectConnectFailure(name: "SSHDialer：host-key 全空白默认拒绝",
                                  config: config(key: key, hostKey: "   "),
                                  targetPort: echo.port, expect: "host-key") && ok
        ok = expectConnectFailure(name: "SSHDialer：host-key 空元素默认拒绝",
                                  config: config(key: key, hostKey: " , ,"),
                                  targetPort: echo.port, expect: "host-key") && ok
        ok = directBlankHostKeyTest() && ok

        // B2-S1：Strict KEX 协商、NEWKEYS 前非法包拒绝、序列号重置（仅 AES-CTR + ETM MAC 的 sshd）。
        if let ctrPort = env("SSH_CTR_PORT").nilIfEmpty {
            ok = echoTest(name: "Strict KEX：AES-CTR + ETM MAC 握手（验证序列号重置）",
                          config: config(key: key, hostKey: env("SSH_HOST_KEY"), port: ctrPort),
                          echoPort: echo.port) && ok
        } else {
            ok = fail("Strict KEX：AES-CTR 测试", "缺少 SSH_CTR_PORT") && ok
        }

        // B2-S2：host key 协商算法绑定（防口令/签名算法降级与截断）。
        ok = hostKeyBindingTests() && ok

        // B2-S5：私钥解析加固与格式兼容。
        let rsaKey = readFile(env("SSH_RSA_KEY_FILE"))
        let pkcs1RSAKey = readFile(env("SSH_PKCS1_RSA_KEY_FILE"))
        let ecdsaKey = readFile(env("SSH_ECDSA_KEY_FILE"))
        let ecP256 = readFile(env("SSH_EC_P256_FILE"))
        let ecP384 = readFile(env("SSH_EC_P384_FILE"))
        let gcmKey = readFile(env("SSH_GCM_KEY_FILE"))
        let gcm128Key = readFile(env("SSH_GCM128_KEY_FILE"))
        ok = echoTest(name: "SSHKeyParser：OpenSSH RSA 私钥认证",
                      config: config(key: rsaKey, hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHKeyParser：PKCS#1 RSA PEM 私钥认证",
                      config: config(key: pkcs1RSAKey, hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHKeyParser：OpenSSH ECDSA 私钥认证",
                      config: config(key: ecdsaKey, hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHKeyParser：SEC1 EC PRIVATE KEY P-256 认证",
                      config: config(key: ecP256, hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHKeyParser：SEC1 EC PRIVATE KEY P-384 认证",
                      config: config(key: ecP384, hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHKeyParser：SEC1 EC PRIVATE KEY P-521 认证",
                      config: config(key: readFile(env("SSH_EC_P521_FILE")),
                                     hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHKeyParser：aes256-gcm@openssh.com 加密私钥认证",
                      config: config(key: gcmKey, passphrase: env("SSH_PASSPHRASE"),
                                     hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = echoTest(name: "SSHKeyParser：aes128-gcm@openssh.com 加密私钥认证",
                      config: config(key: gcm128Key, passphrase: env("SSH_PASSPHRASE"),
                                     hostKey: env("SSH_HOST_KEY")),
                      echoPort: echo.port) && ok
        ok = parserHardeningTests() && ok

        // B2-S3：对端 CHANNEL_CLOSE 后终态下发/收立即返回，不挂起。
        if let closing = ClosingServer() {
            ok = terminalCloseTest(name: "SSHClient：CHANNEL_CLOSE 终态清理（send 报错、receive EOF）",
                                   config: config(key: key, hostKey: env("SSH_HOST_KEY")),
                                   targetPort: closing.port) && ok
        } else {
            ok = fail("ClosingServer", "启动失败") && ok
        }

        // B2-S3：失败终态下新请求立即报错、onFailure 晚注册补报。
        ok = terminalLateFailureTest() && ok

        // B2-S4：keyboard-interactive 提示数、轮次上限与应答解析。
        ok = kbdRoundTripTest() && ok
        ok = kbdLimitTest(name: "SSHTransport：keyboard-interactive numPrompts > 32 拒绝",
                          prompts: 33, rounds: 1, expect: "提示数量超限") && ok
        ok = kbdLimitTest(name: "SSHTransport：keyboard-interactive 轮次 > 8 拒绝",
                          prompts: 1, rounds: 9, expect: "交互轮次超限") && ok

        // B2-S6：认证拒绝（USERAUTH_FAILURE 可继续方法）与传输错误区分。
        ok = authFailureHandlingTests() && ok

        // B2-S1 / B2-S2 / B2-S6：协议级脚本服务端（Strict KEX、EXT_INFO 时机、ssh-rsa 默认禁用）。
        ok = scriptedKexTests() && ok

        exit(ok ? 0 : 1)
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
