// SSHDialer / SSHProxyStream 的真实 sshd 自检（由 scripts/run-ssh-selftest.sh 编译）。
//
// 走完整 Swift 路径：DialerRegistry 里用的同一个 SSHDialer → SSHProxyStream →
// SSHClient（libssh2）。C 层的细节由 Tools/SSHClientProbe.m 覆盖；这里验证
// Swift 适配层的回调、半关闭与错误传播。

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
                let chunk = payload.subdata(in: offset..<(offset + length))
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

private func fail(_ name: String, _ message: String) -> Bool {
    print("FAIL  \(name)：\(message)")
    return false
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
                    hostKey: String) -> [String: String] {
            var cfg = baseConfig()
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

        exit(ok ? 0 : 1)
    }
}
