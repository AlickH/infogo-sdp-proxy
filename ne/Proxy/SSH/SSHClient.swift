import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import Security

/// 纯 Swift SSH-2 客户端（替代 `SSHClient.mm` + `Vendor/libssh2`）。
///
/// 实现 RFC 4251/4252/4253/4254 + OpenSSH 扩展：
/// - 密钥交换：`curve25519-sha256` / `curve25519-sha256@libssh.org`
/// - 主机验签与 pin：`ssh-ed25519` / `ecdsa-sha2-nistp{256,384,521}` / `rsa-sha2-{256,512}` / `ssh-rsa`
/// - 加密与完整性：`aes256-gcm@openssh.com` / `aes128-gcm@openssh.com` / `aes256-ctr` / `aes128-ctr` + `hmac-sha2-{256,512}(-etm)`
/// - 用户认证：`publickey` → `password` → `keyboard-interactive`
/// - 通道转发：`direct-tcpip` 全双工流控 + 半关闭（`SSH_MSG_CHANNEL_EOF`）
final class SSHClient: @unchecked Sendable {

    // MARK: - Physical Interface Provider

    private static let providerLock = NSLock()
    nonisolated(unsafe) private static var physicalInterfaceProvider: (() -> UInt32)? = nil

    static func setDefaultPhysicalInterfaceProvider(_ provider: (() -> UInt32)?) {
        providerLock.lock()
        physicalInterfaceProvider = provider
        providerLock.unlock()
    }

    private static func currentPhysicalInterfaceIndex() -> UInt32 {
        providerLock.lock()
        let p = physicalInterfaceProvider
        providerLock.unlock()
        return p?() ?? 0
    }

    // MARK: - Configuration

    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String?
    private let privateKey: String?
    private let passphrase: String?
    private let hostKeys: [String]
    private let hostKeyAlgorithms: [String]
    private let skipVerify: Bool
    private let connectTimeout: TimeInterval

    private static let channelInitialWindow: UInt32 = 2 * 1024 * 1024
    private static let channelMaxPacket: UInt32 = 32 * 1024
    private static let localWindowAdjustThreshold: UInt32 = 512 * 1024
    private static let maxRecvBufferBytes = 4 * 1024 * 1024
    private static let maxWireOutBytes = 4 * 1024 * 1024

    // MARK: - Synchronized State

    private let lock = NSLock()
    private var _onFailure: ((Error) -> Void)?
    private var cancelled = false
    private var started = false
    private var sockFD: Int32 = -1
    private var wakeReadFD: Int32 = -1
    private var wakeWriteFD: Int32 = -1

    private enum TerminalState {
        case open
        case finished(Error)
        case failed(Error)
    }

    private var terminalState: TerminalState = .open
    private var failureReported = false

    private struct SendChunk {
        var data: Data
        var offset: Int = 0
        var completion: (Error?) -> Void
    }

    private var sendChunks: [SendChunk] = []
    private var sendChunksHead = 0
    private var finishSendRequested = false
    private var eofSent = false

    private var recvBuffer = ByteQueue()
    private var remoteEOF = false
    private var pendingRecvMax: Int = 0
    private var pendingRecvCompletion: ((Data?, Bool, Error?) -> Void)?

    private var localWindowConsumed: UInt32 = 0
    private var localWindowRemaining: UInt32 = 0
    private var localChannelMaxPacket: UInt32 = 0
    private var remoteChannelID: UInt32 = 0
    private var remoteWindow: UInt32 = 0
    private var remoteMaxPacket: UInt32 = 32768

    var onFailure: ((Error) -> Void)? {
        get {
            lock.lock(); defer { lock.unlock() }
            return _onFailure
        }
        set {
            var lateError: Error?
            lock.lock()
            _onFailure = newValue
            if case .failed(let error) = terminalState, !cancelled, !failureReported, newValue != nil {
                failureReported = true
                lateError = error
            }
            lock.unlock()
            if let lateError { newValue?(lateError) }
        }
    }

    init(
        server: String,
        port: UInt16,
        username: String,
        password: String?,
        privateKey: String?,
        passphrase: String?,
        hostKeys: [String]?,
        hostKeyAlgorithms: [String]?,
        skipVerify: Bool,
        connectTimeout: TimeInterval
    ) {
        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.privateKey = privateKey
        self.passphrase = passphrase
        self.hostKeys = hostKeys ?? []
        self.hostKeyAlgorithms = hostKeyAlgorithms ?? []
        self.skipVerify = skipVerify
        self.connectTimeout = connectTimeout > 0 ? connectTimeout : 8

        var fds: [Int32] = [-1, -1]
        if pipe(&fds) == 0 {
            wakeReadFD = fds[0]
            wakeWriteFD = fds[1]
            for fd in fds {
                let flags = fcntl(fd, F_GETFL, 0)
                if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
            }
        }
    }

    deinit {
        closeFDs()
    }

    // MARK: - Public API

    func connect(
        toHost host: String,
        port targetPort: UInt16,
        completion: @escaping @Sendable (Error?) -> Void
    ) {
        lock.lock()
        if started || cancelled {
            let err = makeError(cancelled ? "SSH 连接已取消" : "SSH connect 只允许调用一次")
            lock.unlock()
            completion(err)
            return
        }
        started = true
        lock.unlock()

        let thread = Thread { [self] in
            self.runIOThread(targetHost: host, targetPort: targetPort, connectCompletion: completion)
        }
        thread.name = "com.alick.flame.ssh.io"
        thread.stackSize = 512 * 1024
        thread.start()
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if cancelled {
            let err = makeError("SSH 连接已取消")
            lock.unlock()
            completion(err)
            return
        }
        if case .failed(let err) = terminalState {
            lock.unlock()
            completion(err)
            return
        }
        if case .finished(let err) = terminalState {
            lock.unlock()
            completion(err)
            return
        }
        if finishSendRequested {
            lock.unlock()
            completion(makeError("SSH 写侧已关闭"))
            return
        }
        if data.isEmpty {
            lock.unlock()
            completion(nil)
            return
        }
        sendChunks.append(SendChunk(data: data, offset: 0, completion: completion))
        lock.unlock()
        wakeIOThread()
    }

    func receive(
        withMaximumLength maximumLength: UInt,
        completion: @escaping (Data?, Bool, Error?) -> Void
    ) {
        lock.lock()
        if cancelled {
            let err = makeError("SSH 连接已取消")
            lock.unlock()
            completion(nil, false, err)
            return
        }
        if case .failed(let err) = terminalState {
            lock.unlock()
            completion(nil, false, err)
            return
        }
        if !recvBuffer.isEmpty {
            let take = min(recvBuffer.count, max(1, Int(maximumLength)))
            let out = recvBuffer.takePrefix(take)
            localWindowConsumed &+= UInt32(take)
            let needWindowAdjust = localWindowConsumed >= Self.localWindowAdjustThreshold
            lock.unlock()
            if needWindowAdjust { wakeIOThread() }
            completion(out, false, nil)
            return
        }
        if remoteEOF {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        if case .finished = terminalState {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        pendingRecvMax = max(1, Int(maximumLength))
        pendingRecvCompletion = completion
        lock.unlock()
        wakeIOThread()
    }

    func finishSend() {
        lock.lock()
        finishSendRequested = true
        lock.unlock()
        wakeIOThread()
    }

    func cancel() {
        let cancelErr = makeError("SSH 连接已取消")
        lock.lock()
        let wasCancelled = cancelled
        cancelled = true
        let fd = sockFD
        // shutdown 在所有权锁内完成，避免 I/O 线程 closeFDs 后 fd 编号被复用误操作其他连接。
        if !wasCancelled && fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        lock.unlock()

        wakeIOThread()
        failAllPending(cancelErr)
    }

    // MARK: - Wakeup & Helpers

    private func isCancelled() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    private func wakeIOThread() {
        // 写 wake 管道与 closeFDs 对 fd 的关闭必须串行，避免 close 后 fd 编号被复用污染其他连接。
        lock.lock()
        defer { lock.unlock() }
        let wfd = wakeWriteFD
        guard wfd >= 0 else { return }
        var b: UInt8 = 1
        _ = Darwin.write(wfd, &b, 1)
    }

    private func drainWakePipe() {
        lock.lock()
        defer { lock.unlock() }
        let rfd = wakeReadFD
        guard rfd >= 0 else { return }
        var buf = [UInt8](repeating: 0, count: 64)
        while Darwin.read(rfd, &buf, buf.count) > 0 {}
    }

    private func wakeReadFDValue() -> Int32 {
        lock.lock(); defer { lock.unlock() }
        return wakeReadFD
    }

    private func closeFDs() {
        lock.lock()
        let s = sockFD; sockFD = -1
        let r = wakeReadFD; wakeReadFD = -1
        let w = wakeWriteFD; wakeWriteFD = -1
        lock.unlock()
        if s >= 0 { _ = Darwin.close(s) }
        if r >= 0 { _ = Darwin.close(r) }
        if w >= 0 { _ = Darwin.close(w) }
    }

    private func makeError(_ message: String, code: Int = 1) -> NSError {
        NSError(domain: "SSHClient", code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }

    private func failAllPending(_ error: Error) {
        terminate(error: error, failure: true)
    }

    private func finishGracefully() {
        terminate(error: makeError("SSH 通道已关闭"), failure: false)
    }

    /// 所有退出路径的唯一收口：发布终态、唤醒/失败在途请求、补报晚注册的 onFailure。
    private func terminate(error: Error, failure: Bool) {
        lock.lock()
        if failure {
            if case .open = terminalState { terminalState = .failed(error) }
        } else {
            if case .open = terminalState { terminalState = .finished(error) }
        }
        let recv = pendingRecvCompletion
        pendingRecvCompletion = nil
        pendingRecvMax = 0
        if failure { recvBuffer.removeAll(keepingCapacity: false) }
        let sends = Array(sendChunks[sendChunksHead...])
        sendChunks.removeAll()
        sendChunksHead = 0
        let notify: ((Error) -> Void)?
        if failure && !cancelled && !failureReported, let handler = _onFailure {
            failureReported = true
            notify = handler
        } else {
            notify = nil
        }
        lock.unlock()

        for chunk in sends {
            chunk.completion(error)
        }
        if let recv {
            if failure {
                recv(nil, false, error)
            } else {
                recv(nil, true, nil)
            }
        }
        if let notify {
            notify(error)
        }
    }

    // MARK: - Main I/O Thread

    private func runIOThread(
        targetHost: String,
        targetPort: UInt16,
        connectCompletion: @escaping (Error?) -> Void
    ) {
        defer { closeFDs() }

        let deadline = Date().timeIntervalSinceReferenceDate + connectTimeout
        let fd: Int32
        do {
            fd = try dialTCP(deadline: deadline)
        } catch {
            failAllPending(error)
            connectCompletion(error)
            return
        }

        let transport = SSHTransport(fd: fd, deadline: deadline, isCancelled: { [weak self] in
            self?.isCancelled() ?? true
        })

        do {
            // 1. Banner & KEX
            try transport.handshake(
                hostKeys: hostKeys,
                hostKeyAlgorithms: hostKeyAlgorithms,
                skipVerify: skipVerify
            )

            // 2. Authentication
            try transport.authenticate(
                username: username,
                password: password,
                privateKeyPEM: privateKey,
                passphrase: passphrase
            )

            // 3. Open direct-tcpip channel
            let localWindow = Self.channelInitialWindow
            let localMaxPacket = Self.channelMaxPacket
            let (remID, remWin, remMaxPkt) = try transport.openDirectTCPIP(
                targetHost: targetHost,
                targetPort: targetPort,
                localWindow: localWindow,
                localMaxPacket: localMaxPacket
            )
            lock.lock()
            remoteChannelID = remID
            remoteWindow = remWin
            remoteMaxPacket = max(1024, min(remMaxPkt, Self.channelMaxPacket))
            localWindowRemaining = localWindow
            localChannelMaxPacket = localMaxPacket
            localWindowConsumed = 0
            lock.unlock()
        } catch {
            failAllPending(error)
            connectCompletion(error)
            return
        }

        // Switch socket to non-blocking for multiplexed channel I/O
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        transport.clearDeadline()

        connectCompletion(nil)

        // 4. Full-duplex Channel Event Loop
        runChannelLoop(fd: fd, transport: transport)
    }

    // MARK: - TCP Dial (with IP_BOUND_IF)

    private func dialTCP(deadline: TimeInterval) throws -> Int32 {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP

        var res: UnsafeMutablePointer<addrinfo>?
        let gai = getaddrinfo(server, String(port), &hints, &res)
        guard gai == 0, let first = res else {
            let msg = String(cString: gai_strerror(gai))
            throw makeError("SSH 解析 \(server) 失败：\(msg)")
        }
        defer { freeaddrinfo(first) }

        let boundIF = Self.currentPhysicalInterfaceIndex()
        var lastErrno: Int32 = ECONNREFUSED
        var connectedFD: Int32 = -1

        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let ai = cur {
            cur = ai.pointee.ai_next
            if isCancelled() {
                lastErrno = ECANCELED
                break
            }
            let remaining = deadline - Date().timeIntervalSinceReferenceDate
            if remaining <= 0 {
                lastErrno = ETIMEDOUT
                break
            }

            let fd = Darwin.socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
            if fd < 0 {
                lastErrno = errno
                continue
            }
            var one: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

            // Bind physical interface for non-loopback/non-private targets
            if boundIF > 0 && !Self.isLocalAddress(ai.pointee.ai_addr, family: ai.pointee.ai_family) {
                var ifIdx = boundIF
                if ai.pointee.ai_family == AF_INET {
                    _ = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifIdx, socklen_t(MemoryLayout<UInt32>.size))
                } else if ai.pointee.ai_family == AF_INET6 {
                    _ = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &ifIdx, socklen_t(MemoryLayout<UInt32>.size))
                }
            }

            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

            lock.lock()
            sockFD = fd
            lock.unlock()

            let rc = Darwin.connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen)
            if rc == 0 {
                connectedFD = fd
                break
            } else if errno == EINPROGRESS {
                var connected = false
                while !connected {
                    if isCancelled() {
                        lastErrno = ECANCELED
                        break
                    }
                    let waitRemaining = deadline - Date().timeIntervalSinceReferenceDate
                    if waitRemaining <= 0 {
                        lastErrno = ETIMEDOUT
                        break
                    }
                    let wakeFD = wakeReadFDValue()
                    var pfds = [
                        pollfd(fd: fd, events: Int16(POLLOUT), revents: 0),
                        pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0),
                    ]
                    let nfds: nfds_t = wakeFD >= 0 ? 2 : 1
                    let polled = Darwin.poll(&pfds, nfds, max(1, Int32(waitRemaining * 1000)))
                    if polled < 0 {
                        if errno == EINTR { continue }
                        lastErrno = errno
                        break
                    }
                    if polled == 0 {
                        lastErrno = ETIMEDOUT
                        break
                    }
                    if nfds == 2 && (pfds[1].revents & Int16(POLLIN)) != 0 {
                        drainWakePipe()
                        if isCancelled() {
                            lastErrno = ECANCELED
                            break
                        }
                    }
                    if (pfds[0].revents & Int16(POLLOUT | POLLERR | POLLHUP)) == 0 {
                        continue
                    }
                    var soErr: Int32 = 0
                    var soLen = socklen_t(MemoryLayout<Int32>.size)
                    if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) != 0 {
                        lastErrno = errno
                        break
                    } else if soErr != 0 {
                        lastErrno = soErr
                        break
                    } else {
                        connected = true
                    }
                }
                if connected {
                    connectedFD = fd
                    break
                }
            } else {
                lastErrno = errno
            }

            lock.lock()
            if sockFD == fd { sockFD = -1 }
            lock.unlock()
            _ = Darwin.close(fd)
        }

        guard connectedFD >= 0 else {
            if isCancelled() { throw makeError("SSH 连接已取消") }
            if lastErrno == ETIMEDOUT { throw makeError("SSH 连接超时") }
            throw makeError("SSH 服务器连接失败：\(String(cString: strerror(lastErrno)))")
        }

        // Restore blocking mode for handshake & auth
        let flags = fcntl(connectedFD, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(connectedFD, F_SETFL, flags & ~O_NONBLOCK) }
        var one: Int32 = 1
        _ = setsockopt(connectedFD, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        var sockBuf: Int32 = 2 * 1024 * 1024
        _ = setsockopt(connectedFD, SOL_SOCKET, SO_RCVBUF, &sockBuf, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(connectedFD, SOL_SOCKET, SO_SNDBUF, &sockBuf, socklen_t(MemoryLayout<Int32>.size))
        return connectedFD
    }

    private static func isLocalAddress(_ addr: UnsafeMutablePointer<sockaddr>?, family: Int32) -> Bool {
        guard let addr else { return false }
        if family == AF_INET {
            let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let ip = UInt32(bigEndian: sin.sin_addr.s_addr)
            let b0 = (ip >> 24) & 0xFF
            let b1 = (ip >> 16) & 0xFF
            return b0 == 127 || b0 == 10 || (b0 == 172 && (16...31).contains(b1)) || (b0 == 192 && b1 == 168)
        } else if family == AF_INET6 {
            var a = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
            return withUnsafeBytes(of: &a) { raw in
                let b = Array(raw)
                // ::1 loopback or fe80::/10 link-local or fc00::/7 ULA
                let isLoopback = b[0..<15].allSatisfy { $0 == 0 } && b[15] == 1
                let isLinkLocal = b[0] == 0xFE && (b[1] & 0xC0) == 0x80
                let isULA = (b[0] & 0xFE) == 0xFC
                return isLoopback || isLinkLocal || isULA
            }
        }
        return false
    }

    // MARK: - Full-Duplex Channel Loop

    private func appendOutbound(_ packet: Data, to wireOut: inout Data, offset: Int) throws {
        guard wireOut.count - offset + packet.count <= Self.maxWireOutBytes else {
            throw makeError("SSH 发送缓冲超出上限")
        }
        wireOut.append(packet)
    }

    private func flushBestEffort(fd: Int32, wireOut: inout Data, offset: inout Int) {
        let deadline = Date().timeIntervalSinceReferenceDate + 1.0
        while offset < wireOut.count {
            let remaining = wireOut.count - offset
            let written = wireOut.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(fd, base.advanced(by: offset), remaining, 0)
            }
            if written > 0 {
                offset += written
            } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                let wait = deadline - Date().timeIntervalSinceReferenceDate
                if wait <= 0 { break }
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                if Darwin.poll(&pfd, 1, max(1, Int32(wait * 1000))) <= 0 { break }
            } else if written < 0 && errno == EINTR {
                continue
            } else {
                break
            }
        }
    }

    private func consumeLocalWindow(_ bytes: Int) throws {
        guard bytes >= 0 else { throw makeError("SSH CHANNEL_DATA 长度非法") }
        lock.lock()
        let remaining = localWindowRemaining
        let allowed = UInt64(bytes) <= UInt64(remaining)
        if allowed { localWindowRemaining = remaining - UInt32(bytes) }
        lock.unlock()
        guard allowed else {
            throw makeError("SSH CHANNEL_DATA 超出接收窗口（\(bytes) > \(remaining)）")
        }
    }

    private func runChannelLoop(fd: Int32, transport: SSHTransport) {
        var wireOut = Data()
        var wireOutOffset = 0
        var wireIn = ByteQueue()
        var scratch = [UInt8](repeating: 0, count: 64 * 1024)
        var completedSends: [(Error?) -> Void] = []

        func abort(_ error: Error) {
            for cb in completedSends { cb(error) }
            failAllPending(error)
        }

        while !isCancelled() {
            drainWakePipe()
            completedSends = []

            // 1. Refill local window if consumed >= 512KB
            var windowAdjust: UInt32 = 0
            lock.lock()
            if localWindowConsumed >= Self.localWindowAdjustThreshold {
                windowAdjust = localWindowConsumed
                localWindowConsumed = 0
            }
            lock.unlock()
            if windowAdjust > 0 {
                var w = SSHWriter()
                w.writeUInt8(93) // SSH_MSG_CHANNEL_WINDOW_ADJUST
                w.writeUInt32(remoteChannelID)
                w.writeUInt32(windowAdjust)
                do {
                    let pkt = try transport.encryptPacket(w.data)
                    try appendOutbound(pkt, to: &wireOut, offset: wireOutOffset)
                    lock.lock()
                    localWindowRemaining &+= windowAdjust
                    lock.unlock()
                } catch {
                    abort(error)
                    return
                }
            }

            // 2. Pack queued application sends into SSH_MSG_CHANNEL_DATA
            var packError: Error?
            lock.lock()
            while sendChunksHead < sendChunks.count && remoteWindow > 0 && (wireOut.count - wireOutOffset) < 512 * 1024 {
                var chunk = sendChunks[sendChunksHead]
                let avail = chunk.data.count - chunk.offset
                let toSend = min(avail, Int(min(remoteWindow, remoteMaxPacket)))
                guard toSend > 0 else { break }

                let sliceStart = chunk.data.startIndex + chunk.offset
                let slice = chunk.data[sliceStart..<(sliceStart + toSend)]
                var w = SSHWriter()
                w.writeUInt8(94) // SSH_MSG_CHANNEL_DATA
                w.writeUInt32(remoteChannelID)
                w.writeBytes(Data(slice))
                guard let pkt = try? transport.encryptPacket(w.data) else {
                    packError = makeError("SSH 加密数据包失败")
                    break
                }
                wireOut.append(pkt)
                remoteWindow &-= UInt32(toSend)
                chunk.offset += toSend
                if chunk.offset >= chunk.data.count {
                    completedSends.append(chunk.completion)
                    sendChunksHead += 1
                } else {
                    sendChunks[sendChunksHead] = chunk
                }
            }
            if sendChunksHead > 0 && sendChunksHead == sendChunks.count {
                sendChunks.removeAll(keepingCapacity: true)
                sendChunksHead = 0
            } else if sendChunksHead > 64 {
                sendChunks.removeFirst(sendChunksHead)
                sendChunksHead = 0
            }

            // 3. Send CHANNEL_EOF if finishSend requested & all sends queued
            var shouldSendEOF = false
            if finishSendRequested && !eofSent && sendChunksHead == sendChunks.count {
                eofSent = true
                shouldSendEOF = true
            }
            lock.unlock()

            if let packError {
                abort(packError)
                return
            }

            if shouldSendEOF {
                var w = SSHWriter()
                w.writeUInt8(96) // SSH_MSG_CHANNEL_EOF
                w.writeUInt32(remoteChannelID)
                do {
                    let pkt = try transport.encryptPacket(w.data)
                    try appendOutbound(pkt, to: &wireOut, offset: wireOutOffset)
                } catch {
                    abort(error)
                    return
                }
            }

            // 4. Flush wireOut non-blocking
            while wireOutOffset < wireOut.count {
                let remaining = wireOut.count - wireOutOffset
                let written = wireOut.withUnsafeBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return Darwin.send(fd, base.advanced(by: wireOutOffset), remaining, 0)
                }
                if written > 0 {
                    wireOutOffset += written
                } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break
                } else if written < 0 && errno == EINTR {
                    continue
                } else {
                    let err = makeError("SSH 写入失败：\(String(cString: strerror(errno)))")
                    abort(err)
                    return
                }
            }
            if wireOutOffset == wireOut.count {
                wireOut.removeAll(keepingCapacity: true)
                wireOutOffset = 0
            } else if wireOutOffset > 64 * 1024 {
                wireOut.removeFirst(wireOutOffset)
                wireOutOffset = 0
            }

            for cb in completedSends { cb(nil) }

            // 5. Read available encrypted bytes from socket
            var socketClosed = false
            while true {
                let n = Darwin.recv(fd, &scratch, scratch.count, 0)
                if n > 0 {
                    wireIn.append(contentsOf: scratch[0..<n])
                    if wireIn.count >= 1024 * 1024 { break }
                } else if n == 0 {
                    socketClosed = true
                    break
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    break
                } else if errno == EINTR {
                    continue
                } else {
                    failAllPending(makeError("SSH 读取失败：\(String(cString: strerror(errno)))"))
                    return
                }
            }

            // 6. Decode complete SSH packets from wireIn
            do {
                while let payload = try transport.tryDecryptPacket(from: &wireIn) {
                    guard let msgType = payload.first else { continue }
                    switch msgType {
                    case 2, 4:
                        break // IGNORE / DEBUG（首次 NEWKEYS 后允许）
                    case 7:
                        try transport.consumeSessionExtInfo()
                    case 20:
                        // 不支持会话期 rekey：显式断开，避免静默忽略后服务端等待 KEX_ECDH_INIT 挂死。
                        var dw = SSHWriter()
                        dw.writeUInt8(1) // SSH_MSG_DISCONNECT
                        dw.writeUInt32(3) // SSH_DISCONNECT_KEY_EXCHANGE_FAILED
                        dw.writeString("SSH 会话期不支持密钥重协商")
                        dw.writeString("")
                        if let pkt = try? transport.encryptPacket(dw.data),
                           (try? appendOutbound(pkt, to: &wireOut, offset: wireOutOffset)) != nil {
                            flushBestEffort(fd: fd, wireOut: &wireOut, offset: &wireOutOffset)
                        }
                        throw makeError("SSH 服务端发起密钥重协商（SSH_MSG_KEXINIT），本客户端不支持")

                    case 94: // SSH_MSG_CHANNEL_DATA
                        var r = SSHReader(payload)
                        _ = try r.readUInt8()
                        let recipient = try r.readUInt32()
                        let appData = try r.readBytes()
                        guard recipient == 0 else {
                            throw makeError("SSH CHANNEL_DATA 目标通道非法 \(recipient)")
                        }
                        lock.lock()
                        let maxPacket = localChannelMaxPacket
                        lock.unlock()
                        guard appData.count <= Int(maxPacket) else {
                            throw makeError("SSH CHANNEL_DATA 超过最大包长（\(appData.count) > \(maxPacket)）")
                        }
                        try consumeLocalWindow(appData.count)
                        try deliverReceivedData(appData)

                    case 93: // SSH_MSG_CHANNEL_WINDOW_ADJUST
                        var r = SSHReader(payload)
                        _ = try r.readUInt8()
                        let recipient = try r.readUInt32()
                        let delta = try r.readUInt32()
                        guard recipient == 0 else {
                            throw makeError("SSH CHANNEL_WINDOW_ADJUST 目标通道非法 \(recipient)")
                        }
                        lock.lock()
                        let (newWindow, overflow) = remoteWindow.addingReportingOverflow(delta)
                        if !overflow { remoteWindow = newWindow }
                        lock.unlock()
                        guard !overflow else {
                            throw makeError("SSH 通道发送窗口溢出（+\(delta)）")
                        }

                    case 96: // SSH_MSG_CHANNEL_EOF
                        var r = SSHReader(payload)
                        _ = try r.readUInt8()
                        let recipient = try r.readUInt32()
                        guard recipient == 0 else {
                            throw makeError("SSH CHANNEL_EOF 目标通道非法 \(recipient)")
                        }
                        deliverRemoteEOF()

                    case 97: // SSH_MSG_CHANNEL_CLOSE
                        var r = SSHReader(payload)
                        _ = try r.readUInt8()
                        let recipient = try r.readUInt32()
                        guard recipient == 0 else {
                            throw makeError("SSH CHANNEL_CLOSE 目标通道非法 \(recipient)")
                        }
                        var w = SSHWriter()
                        w.writeUInt8(97)
                        w.writeUInt32(remoteChannelID)
                        if let pkt = try? transport.encryptPacket(w.data) {
                            _ = try? appendOutbound(pkt, to: &wireOut, offset: wireOutOffset)
                            flushBestEffort(fd: fd, wireOut: &wireOut, offset: &wireOutOffset)
                        }
                        deliverRemoteEOF()
                        finishGracefully()
                        return

                    case 80: // SSH_MSG_GLOBAL_REQUEST
                        var r = SSHReader(payload)
                        _ = try r.readUInt8()
                        _ = try r.readString()
                        let wantReply = try r.readBool()
                        if wantReply {
                            var w = SSHWriter()
                            w.writeUInt8(82) // SSH_MSG_REQUEST_FAILURE
                            let pkt = try transport.encryptPacket(w.data)
                            try appendOutbound(pkt, to: &wireOut, offset: wireOutOffset)
                        }

                    case 1: // SSH_MSG_DISCONNECT
                        failAllPending(makeError("SSH 服务端断开连接"))
                        return

                    default:
                        break // EXTENDED_DATA (95), CHANNEL_REQUEST (98)
                    }
                }
            } catch {
                failAllPending(error)
                return
            }

            if socketClosed {
                deliverRemoteEOF()
                finishGracefully()
                return
            }

            // 7. Poll for socket readability/writability or wakeup pipe
            let wantWrite = (wireOutOffset < wireOut.count) || {
                lock.lock(); defer { lock.unlock() }
                return (sendChunksHead < sendChunks.count && remoteWindow > 0)
                    || (finishSendRequested && !eofSent && sendChunksHead == sendChunks.count)
                    || localWindowConsumed >= Self.localWindowAdjustThreshold
            }()

            if wantWrite && (wireOutOffset < wireOut.count) == false {
                // Immediately loop to pack more data
                continue
            }

            let wakeFD = wakeReadFDValue()
            var pfds = [
                pollfd(fd: fd, events: Int16(POLLIN | (wantWrite ? POLLOUT : 0)), revents: 0),
                pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0),
            ]
            let nfds: nfds_t = wakeFD >= 0 ? 2 : 1
            _ = Darwin.poll(&pfds, nfds, 1000)
        }

        failAllPending(makeError("SSH 连接已取消"))
    }

    private func deliverReceivedData(_ data: Data) throws {
        guard !data.isEmpty else { return }
        lock.lock()
        guard recvBuffer.count + data.count <= Self.maxRecvBufferBytes else {
            lock.unlock()
            throw makeError("SSH 接收缓冲超出上限")
        }
        recvBuffer.append(data)
        if let cb = pendingRecvCompletion {
            let take = min(recvBuffer.count, pendingRecvMax)
            let out = recvBuffer.takePrefix(take)
            localWindowConsumed &+= UInt32(take)
            pendingRecvCompletion = nil
            pendingRecvMax = 0
            lock.unlock()
            cb(out, false, nil)
        } else {
            lock.unlock()
        }
    }

    private func deliverRemoteEOF() {
        lock.lock()
        remoteEOF = true
        if let cb = pendingRecvCompletion, recvBuffer.isEmpty {
            pendingRecvCompletion = nil
            pendingRecvMax = 0
            lock.unlock()
            cb(nil, true, nil)
        } else {
            lock.unlock()
        }
    }
}

// MARK: - SSH-2 Transport, KEX, Auth & Packet Cipher

final class SSHTransport {
    private let fd: Int32
    private var deadline: TimeInterval?
    private let isCancelled: () -> Bool

    private var txSeq: UInt32 = 0
    private var rxSeq: UInt32 = 0
    private var sessionID = Data()
    private var serverSigAlgs: Set<String> = []
    private var authMethodsAllowed: Set<String>?

    private var strictKexNegotiated = false
    private var preKexIgnorableSeen = false
    private var kexInitReceived = false
    private var firstNewKeysReceived = false
    private var extInfoReceived = false

    private var txCipher: PacketCipher = .none
    private var rxCipher: PacketCipher = .none
    private var rxBuffer = ByteQueue()

    init(fd: Int32, deadline: TimeInterval, isCancelled: @escaping () -> Bool) {
        self.fd = fd
        self.deadline = deadline
        self.isCancelled = isCancelled
    }

    func clearDeadline() {
        deadline = nil
    }

    private func makeError(_ msg: String) -> NSError {
        NSError(domain: "SSHClient", code: 2, userInfo: [NSLocalizedDescriptionKey: msg])
    }

    private func isPastDeadline() -> Bool {
        if let deadline, Date().timeIntervalSinceReferenceDate > deadline { return true }
        return false
    }

    private func checkAborted() throws {
        if isCancelled() { throw makeError("SSH 连接已取消") }
        if isPastDeadline() { throw makeError("SSH 握手超时") }
    }

    // MARK: Blocking Socket I/O (during handshake & auth)

    private func writeAll(_ data: Data) throws {
        var offset = 0
        while offset < data.count {
            try checkAborted()
            let n = data.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(fd, base.advanced(by: offset), data.count - offset, 0)
            }
            if n > 0 {
                offset += n
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                throw makeError("SSH 写入失败：\(String(cString: strerror(errno)))")
            }
        }
    }

    private func readMoreBlocking() throws {
        if isCancelled() { throw makeError("SSH 连接已取消") }
        if let dl = deadline {
            let rem = dl - Date().timeIntervalSinceReferenceDate
            if rem <= 0 { throw makeError("SSH 握手超时") }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let p = Darwin.poll(&pfd, 1, max(1, Int32(rem * 1000)))
            if p == 0 { throw makeError("SSH 握手超时") }
            if p < 0 && errno != EINTR {
                throw makeError("SSH 读取失败：\(String(cString: strerror(errno)))")
            }
        }
        var buf = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n > 0 {
                rxBuffer.append(contentsOf: buf[0..<n])
                return
            } else if n == 0 {
                throw makeError("SSH 服务端提前关闭连接")
            } else if errno == EINTR {
                if isCancelled() { throw makeError("SSH 连接已取消") }
                continue
            } else {
                throw makeError("SSH 读取失败：\(String(cString: strerror(errno)))")
            }
        }
    }

    private func readBanner() throws -> String {
        for _ in 0..<64 {
            while let nl = rxBuffer.firstIndex(of: 0x0A) {
                let lineData = rxBuffer.subdata(offset: 0, count: nl)
                rxBuffer.consume(nl + 1)
                var line = String(data: lineData, encoding: .utf8) ?? ""
                if line.hasSuffix("\r") { line.removeLast() }
                if line.hasPrefix("SSH-") {
                    return line
                }
            }
            try readMoreBlocking()
        }
        throw makeError("未收到有效的 SSH 版本标识")
    }

    // MARK: Packet Encrypt / Decrypt

    func encryptPacket(_ payload: Data) throws -> Data {
        let seq = txSeq
        txSeq &+= 1
        return try txCipher.encrypt(payload: payload, seq: seq)
    }

    fileprivate func tryDecryptPacket(from buffer: inout ByteQueue) throws -> Data? {
        guard let payload = try rxCipher.tryDecrypt(from: &buffer, seq: rxSeq) else {
            return nil
        }
        rxSeq &+= 1
        return payload
    }

    private func sendPacket(_ payload: Data) throws {
        let wire = try encryptPacket(payload)
        try writeAll(wire)
    }

    private func readPacket() throws -> Data {
        while true {
            try checkAborted()
            if let payload = try tryDecryptPacket(from: &rxBuffer) {
                guard let msg = payload.first else { continue }
                if msg == 2 || msg == 4 {
                    if !kexInitReceived { preKexIgnorableSeen = true }
                    // Strict KEX：首次 NEWKEYS 前不得出现 IGNORE/DEBUG。
                    if strictKexNegotiated && !firstNewKeysReceived {
                        throw makeError("Strict KEX：首次 NEWKEYS 前收到非法消息 \(msg)")
                    }
                    continue
                }
                if msg == 7 { // SSH_MSG_EXT_INFO
                    // 仅允许在首次 NEWKEYS 之后接收一次；AES-GCM 下明文注入的 EXT_INFO
                    // 可伪造 server-sig-algs 把 RSA 认证降级到 SHA-1。
                    guard firstNewKeysReceived, !extInfoReceived else {
                        throw makeError("SSH_MSG_EXT_INFO 时机非法或重复")
                    }
                    extInfoReceived = true
                    parseExtInfo(payload)
                    continue
                }
                if msg == 1 { // SSH_MSG_DISCONNECT
                    var r = SSHReader(payload)
                    _ = try? r.readUInt8()
                    _ = try? r.readUInt32()
                    let desc = (try? r.readString()) ?? "disconnected"
                    throw makeError("SSH 服务端断开：\(desc)")
                }
                if msg == 20 && firstNewKeysReceived {
                    throw makeError("SSH 服务端发起密钥重协商（SSH_MSG_KEXINIT），本客户端不支持")
                }
                return payload
            }
            try readMoreBlocking()
        }
    }

    /// 会话期 EXT_INFO：仅当此前未消费过时忽略本次内容（认证已完成，不再解析为
    /// server-sig-algs），重复出现直接断开；与握手期 readPacket 的规则保持一致。
    func consumeSessionExtInfo() throws {
        guard firstNewKeysReceived, !extInfoReceived else {
            throw makeError("SSH 会话期收到重复的 SSH_MSG_EXT_INFO")
        }
        extInfoReceived = true
    }

    private func parseExtInfo(_ payload: Data) {
        var r = SSHReader(payload)
        guard (try? r.readUInt8()) == 7,
              let count = try? r.readUInt32() else { return }
        for _ in 0..<min(count, 32) {
            guard let name = try? r.readString(),
                  let value = try? r.readString() else { break }
            if name == "server-sig-algs" {
                serverSigAlgs = Set(value.split(separator: ",").map(String.init))
            }
        }
    }

    // MARK: Handshake & KEX

    /// 纯空白元素不算已配置的 host-key；方案 B 下空/全空白配置默认拒绝。
    private func hasUsableHostKey(_ entries: [String]) -> Bool {
        entries.contains { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    func handshake(hostKeys: [String], hostKeyAlgorithms: [String], skipVerify: Bool) throws {
        if !hasUsableHostKey(hostKeys) && !skipVerify {
            throw makeError("SSH 未配置 host-key，默认拒绝连接；确需跳过校验请显式开启 skipVerify")
        }
        let clientBanner = "SSH-2.0-Flame_1.0"
        try writeAll(Data((clientBanner + "\r\n").utf8))
        let serverBanner = try readBanner()

        // Build client KEXINIT
        let kexAlgs = ["curve25519-sha256", "curve25519-sha256@libssh.org"]
        let offeredKexAlgs = kexAlgs + ["kex-strict-c-v00@openssh.com", "ext-info-c"]
        let defaultHostKeyAlgs = [
            "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256",
        ]
        let hkAlgs = hostKeyAlgorithms.isEmpty ? defaultHostKeyAlgs : hostKeyAlgorithms
        let cipherAlgs = ["aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes128-ctr"]
        let macAlgs = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"]
        let compAlgs = ["none"]

        var cookie = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, cookie.count, &cookie) == errSecSuccess else {
            throw makeError("SSH 随机数生成失败")
        }

        var kw = SSHWriter()
        kw.writeUInt8(20) // SSH_MSG_KEXINIT
        kw.data.append(contentsOf: cookie)
        kw.writeString(offeredKexAlgs.joined(separator: ","))
        kw.writeString(hkAlgs.joined(separator: ","))
        kw.writeString(cipherAlgs.joined(separator: ","))
        kw.writeString(cipherAlgs.joined(separator: ","))
        kw.writeString(macAlgs.joined(separator: ","))
        kw.writeString(macAlgs.joined(separator: ","))
        kw.writeString(compAlgs.joined(separator: ","))
        kw.writeString(compAlgs.joined(separator: ","))
        kw.writeString("")
        kw.writeString("")
        kw.writeBool(false)
        kw.writeUInt32(0)
        let clientKexInit = kw.data
        try sendPacket(clientKexInit)

        // Read server KEXINIT
        let serverKexInit = try readPacket()
        var sr = SSHReader(serverKexInit)
        guard try sr.readUInt8() == 20 else { throw makeError("期望 SSH_MSG_KEXINIT") }
        _ = try sr.readRaw(16) // cookie
        let sKex = try sr.readString().split(separator: ",").map(String.init)
        let sHK = try sr.readString().split(separator: ",").map(String.init)
        let sC2SCipher = try sr.readString().split(separator: ",").map(String.init)
        let sS2CCipher = try sr.readString().split(separator: ",").map(String.init)
        let sC2SMac = try sr.readString().split(separator: ",").map(String.init)
        let sS2CMac = try sr.readString().split(separator: ",").map(String.init)
        let sC2SComp = try sr.readString().split(separator: ",").map(String.init)
        let sS2CComp = try sr.readString().split(separator: ",").map(String.init)
        _ = try sr.readString(); _ = try sr.readString()
        let firstKexFollows = try sr.readBool()
        _ = try sr.readUInt32()

        strictKexNegotiated = sKex.contains("kex-strict-s-v00@openssh.com")
        kexInitReceived = true
        if strictKexNegotiated && preKexIgnorableSeen {
            throw makeError("Strict KEX：KEXINIT 前收到 IGNORE/DEBUG")
        }

        guard let negotiatedKexAlg = kexAlgs.first(where: { sKex.contains($0) }) else {
            throw makeError("无法协商 KEX 算法（仅支持 curve25519-sha256）")
        }
        guard let negotiatedHKAlg = hkAlgs.first(where: { sHK.contains($0) }) else {
            throw makeError("无法协商 host-key 算法")
        }
        guard let c2sCipherName = cipherAlgs.first(where: { sC2SCipher.contains($0) }),
              let s2cCipherName = cipherAlgs.first(where: { sS2CCipher.contains($0) }) else {
            throw makeError("无法协商加密算法")
        }
        let c2sMacName = macAlgs.first(where: { sC2SMac.contains($0) }) ?? ""
        let s2cMacName = macAlgs.first(where: { sS2CMac.contains($0) }) ?? ""
        guard sC2SComp.contains("none"), sS2CComp.contains("none") else {
            throw makeError("服务端要求不支持的压缩算法")
        }
        if c2sCipherName.hasSuffix("-ctr") && c2sMacName.isEmpty {
            throw makeError("AES-CTR 无法协商 MAC 算法")
        }
        if s2cCipherName.hasSuffix("-ctr") && s2cMacName.isEmpty {
            throw makeError("AES-CTR 无法协商 MAC 算法")
        }

        if firstKexFollows && (sKex.first != negotiatedKexAlg || sHK.first != negotiatedHKAlg) {
            _ = try readPacket() // discard guessed packet
        }

        // Curve25519 ECDH
        let ephPriv = Curve25519.KeyAgreement.PrivateKey()
        let qc = ephPriv.publicKey.rawRepresentation
        var ecdhInit = SSHWriter()
        ecdhInit.writeUInt8(30) // SSH_MSG_KEX_ECDH_INIT
        ecdhInit.writeBytes(qc)
        try sendPacket(ecdhInit.data)

        let ecdhReply = try readPacket()
        var rr = SSHReader(ecdhReply)
        guard try rr.readUInt8() == 31 else { throw makeError("期望 SSH_MSG_KEX_ECDH_REPLY") }
        let serverHostKeyBlob = try rr.readBytes()
        let qs = try rr.readBytes()
        let hostSigBlob = try rr.readBytes()

        let peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: qs)
        let sharedSecret = try ephPriv.sharedSecretFromKeyAgreement(with: peerPub)
        let sharedBytes = sharedSecret.withUnsafeBytes { Data($0) }

        // Compute exchange hash H = SHA256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
        var hw = SSHWriter()
        hw.writeString(clientBanner)
        hw.writeString(serverBanner)
        hw.writeBytes(clientKexInit)
        hw.writeBytes(serverKexInit)
        hw.writeBytes(serverHostKeyBlob)
        hw.writeBytes(qc)
        hw.writeBytes(qs)
        hw.writeMPInt(sharedBytes)
        let exchangeHash = Data(SHA256.hash(data: hw.data))
        if sessionID.isEmpty { sessionID = exchangeHash }

        // Verify host key signature & pin
        try SSHHostKeyVerifier.verify(
            hostKeyBlob: serverHostKeyBlob,
            signatureBlob: hostSigBlob,
            exchangeHash: exchangeHash,
            negotiatedAlgorithm: negotiatedHKAlg
        )
        try verifyHostKeyPin(serverHostKeyBlob: serverHostKeyBlob, pinnedEntries: hostKeys, skipVerify: skipVerify)

        // Exchange NEWKEYS
        try sendPacket(Data([21]))
        let newKeys = try readPacket()
        guard newKeys.first == 21 else { throw makeError("期望 SSH_MSG_NEWKEYS") }
        firstNewKeysReceived = true

        // Derive transport keys (RFC 4253 §7.2)
        var kEncoded = SSHWriter()
        kEncoded.writeMPInt(sharedBytes)
        let kMPInt = kEncoded.data

        func deriveKey(_ letter: UInt8, length: Int) -> Data {
            var out = Data()
            var h = SHA256()
            h.update(data: kMPInt)
            h.update(data: exchangeHash)
            h.update(data: Data([letter]))
            h.update(data: sessionID)
            out.append(contentsOf: h.finalize())
            while out.count < length {
                var h2 = SHA256()
                h2.update(data: kMPInt)
                h2.update(data: exchangeHash)
                h2.update(data: out)
                out.append(contentsOf: h2.finalize())
            }
            return out.prefix(length)
        }

        txCipher = try PacketCipher.make(
            cipherName: c2sCipherName,
            macName: c2sMacName,
            iv: deriveKey(UInt8(ascii: "A"), length: 16),
            key: deriveKey(UInt8(ascii: "C"), length: 32),
            macKey: deriveKey(UInt8(ascii: "E"), length: 64),
            isEncrypt: true
        )
        rxCipher = try PacketCipher.make(
            cipherName: s2cCipherName,
            macName: s2cMacName,
            iv: deriveKey(UInt8(ascii: "B"), length: 16),
            key: deriveKey(UInt8(ascii: "D"), length: 32),
            macKey: deriveKey(UInt8(ascii: "F"), length: 64),
            isEncrypt: false
        )
        // Strict KEX 协商成功时，安装新 cipher 后序列号归零；普通 KEX 仍按 RFC 4253 §6.4 保持递增。
        if strictKexNegotiated {
            txSeq = 0
            rxSeq = 0
        }
    }

    private func verifyHostKeyPin(serverHostKeyBlob: Data, pinnedEntries: [String], skipVerify: Bool) throws {
        if skipVerify { return }
        guard hasUsableHostKey(pinnedEntries) else {
            throw makeError("SSH 未配置 host-key，默认拒绝连接；确需跳过校验请显式开启 skipVerify")
        }
        for entry in pinnedEntries {
            let parts = entry.split(whereSeparator: { $0.isWhitespace || $0.isNewline })
            let encoded = parts.count >= 2 ? String(parts[1]) : (parts.count == 1 ? String(parts[0]) : "")
            guard !encoded.isEmpty,
                  let pinned = Data(base64Encoded: encoded, options: .ignoreUnknownCharacters) else {
                continue
            }
            if pinned == serverHostKeyBlob { return }
        }
        let fp = serverHostKeyBlob.base64EncodedString()
        throw makeError("SSH host key 不匹配（服务端 \(fp)）")
    }

    // MARK: Authentication (RFC 4252)

    func authenticate(
        username: String,
        password: String?,
        privateKeyPEM: String?,
        passphrase: String?
    ) throws {
        var req = SSHWriter()
        req.writeUInt8(5) // SSH_MSG_SERVICE_REQUEST
        req.writeString("ssh-userauth")
        try sendPacket(req.data)

        let acc = try readPacket()
        guard acc.first == 6 else { throw makeError("SSH 服务端拒绝 ssh-userauth 服务") }

        var lastError: Error? = nil

        // 1. Public key authentication（私钥解析失败属本地错误，可继续尝试口令；
        //    网络/协议错误必须直接上抛，不能当成认证拒绝继续走下一种方式。）
        if let pem = privateKeyPEM, !pem.isEmpty {
            var key: SSHPrivateKey?
            do {
                key = try SSHKeyParser.parse(pem: pem, passphrase: passphrase, isCancelled: { [weak self] in
                    guard let self else { return true }
                    return self.isCancelled() || self.isPastDeadline()
                })
            } catch let error as SSHKeyError {
                if case .cancelled = error { throw error }
                lastError = error
            } catch {
                lastError = error
            }
            if let key {
                if try tryPublicKeyAuth(username: username, key: key) {
                    return
                }
                lastError = makeError("SSH 私钥认证被服务端拒绝")
            }
        }

        // 2. Password + keyboard-interactive fallback
        if let pwd = password, !pwd.isEmpty {
            if (authMethodsAllowed?.contains("password") ?? true),
               try tryPasswordAuth(username: username, password: pwd) {
                return
            }
            if (authMethodsAllowed?.contains("keyboard-interactive") ?? true),
               try tryKeyboardInteractiveAuth(username: username, password: pwd) {
                return
            }
            lastError = makeError("SSH 密码 / keyboard-interactive 认证失败")
        }

        throw lastError ?? makeError("SSH 没有可用的认证方式")
    }

    private func parseUserAuthFailure(_ payload: Data) throws -> (methods: Set<String>, partialSuccess: Bool) {
        var r = SSHReader(payload)
        _ = try r.readUInt8()
        let list = try r.readString()
        let partial = try r.readBool()
        return (Set(list.split(separator: ",").map(String.init)), partial)
    }

    private func tryPublicKeyAuth(username: String, key: SSHPrivateKey) throws -> Bool {
        let pubBlob = key.publicKeyBlob
        var algs = key.signatureAlgorithms
        if !serverSigAlgs.isEmpty {
            let filtered = algs.filter { serverSigAlgs.contains($0) }
            if !filtered.isEmpty { algs = filtered }
        }

        for alg in algs {
            try checkAborted()
            var toSign = SSHWriter()
            toSign.writeBytes(sessionID)
            toSign.writeUInt8(50) // SSH_MSG_USERAUTH_REQUEST
            toSign.writeString(username)
            toSign.writeString("ssh-connection")
            toSign.writeString("publickey")
            toSign.writeBool(true)
            toSign.writeString(alg)
            toSign.writeBytes(pubBlob)

            let sigBlob = try key.sign(toSign.data, algorithm: alg)

            var pkt = SSHWriter()
            pkt.writeUInt8(50)
            pkt.writeString(username)
            pkt.writeString("ssh-connection")
            pkt.writeString("publickey")
            pkt.writeBool(true)
            pkt.writeString(alg)
            pkt.writeBytes(pubBlob)
            pkt.writeBytes(sigBlob)
            try sendPacket(pkt.data)

            while true {
                let resp = try readPacket()
                guard let t = resp.first else { continue }
                if t == 52 { return true }  // SSH_MSG_USERAUTH_SUCCESS
                if t == 53 { continue }     // SSH_MSG_USERAUTH_BANNER
                if t == 51 {                // SSH_MSG_USERAUTH_FAILURE
                    let failure = try parseUserAuthFailure(resp)
                    authMethodsAllowed = failure.methods
                    break
                }
                throw makeError("SSH 公钥认证收到意外消息 \(t)")
            }
            if let allowed = authMethodsAllowed, !allowed.contains("publickey") { break }
        }
        return false
    }

    private func tryPasswordAuth(username: String, password: String) throws -> Bool {
        try checkAborted()
        var pkt = SSHWriter()
        pkt.writeUInt8(50)
        pkt.writeString(username)
        pkt.writeString("ssh-connection")
        pkt.writeString("password")
        pkt.writeBool(false)
        pkt.writeString(password)
        try sendPacket(pkt.data)

        while true {
            let resp = try readPacket()
            guard let t = resp.first else { continue }
            if t == 52 { return true }
            if t == 53 { continue }
            if t == 51 {
                let failure = try parseUserAuthFailure(resp)
                authMethodsAllowed = failure.methods
                return false
            }
            throw makeError("SSH 密码认证收到意外消息 \(t)")
        }
    }

    func tryKeyboardInteractiveAuth(username: String, password: String) throws -> Bool {
        try checkAborted()
        var pkt = SSHWriter()
        pkt.writeUInt8(50)
        pkt.writeString(username)
        pkt.writeString("ssh-connection")
        pkt.writeString("keyboard-interactive")
        pkt.writeString("")
        pkt.writeString("")
        try sendPacket(pkt.data)

        var rounds = 0
        while true {
            try checkAborted()
            let resp = try readPacket()
            guard let t = resp.first else { continue }
            if t == 52 { return true }
            if t == 53 { continue }
            if t == 51 {
                let failure = try parseUserAuthFailure(resp)
                authMethodsAllowed = failure.methods
                return false
            }
            if t == 60 { // SSH_MSG_USERAUTH_INFO_REQUEST
                rounds += 1
                guard rounds <= 8 else {
                    throw makeError("SSH keyboard-interactive 交互轮次超限")
                }
                var r = SSHReader(resp)
                _ = try r.readUInt8()
                _ = try r.readString() // name
                _ = try r.readString() // instruction
                _ = try r.readString() // language
                let numPrompts = try r.readUInt32()
                guard numPrompts <= 32 else {
                    throw makeError("SSH keyboard-interactive 提示数量超限（\(numPrompts)）")
                }
                for _ in 0..<numPrompts {
                    _ = try r.readString() // prompt
                    _ = try r.readBool()   // echo
                }
                var reply = SSHWriter()
                reply.writeUInt8(61) // SSH_MSG_USERAUTH_INFO_RESPONSE
                reply.writeUInt32(numPrompts)
                for _ in 0..<numPrompts {
                    reply.writeString(password)
                }
                try sendPacket(reply.data)
                continue
            }
            throw makeError("SSH keyboard-interactive 认证收到意外消息 \(t)")
        }
    }

    // MARK: direct-tcpip Channel Open (RFC 4254)

    func openDirectTCPIP(
        targetHost: String,
        targetPort: UInt16,
        localWindow: UInt32,
        localMaxPacket: UInt32
    ) throws -> (remoteChannelID: UInt32, remoteWindow: UInt32, remoteMaxPacket: UInt32) {
        try checkAborted()
        var w = SSHWriter()
        w.writeUInt8(90) // SSH_MSG_CHANNEL_OPEN
        w.writeString("direct-tcpip")
        w.writeUInt32(0) // sender channel
        w.writeUInt32(localWindow)
        w.writeUInt32(localMaxPacket)
        w.writeString(targetHost)
        w.writeUInt32(UInt32(targetPort))
        w.writeString("127.0.0.1")
        w.writeUInt32(0)
        try sendPacket(w.data)

        while true {
            try checkAborted()
            let resp = try readPacket()
            guard let t = resp.first else { continue }
            if t == 80 { // GLOBAL_REQUEST (e.g. hostkeys-00@openssh.com)
                var r = SSHReader(resp)
                _ = try? r.readUInt8()
                _ = try? r.readString()
                if (try? r.readBool()) == true {
                    try? sendPacket(Data([82])) // REQUEST_FAILURE
                }
                continue
            }
            if t == 91 { // SSH_MSG_CHANNEL_OPEN_CONFIRMATION
                var r = SSHReader(resp)
                _ = try r.readUInt8()
                let recipient = try r.readUInt32()
                guard recipient == 0 else {
                    throw makeError("SSH CHANNEL_OPEN_CONFIRMATION 目标通道非法 \(recipient)")
                }
                let remID = try r.readUInt32()
                let remWin = try r.readUInt32()
                let remMax = try r.readUInt32()
                return (remID, remWin, remMax)
            }
            if t == 92 { // SSH_MSG_CHANNEL_OPEN_FAILURE
                var r = SSHReader(resp)
                _ = try r.readUInt8()
                let recipient = try r.readUInt32()
                guard recipient == 0 else {
                    throw makeError("SSH CHANNEL_OPEN_FAILURE 目标通道非法 \(recipient)")
                }
                let reason = (try? r.readUInt32()) ?? 0
                let desc = (try? r.readString()) ?? ""
                throw makeError("SSH direct-tcpip 打开失败（code=\(reason) \(desc)）")
            }
        }
    }
}

// MARK: - Read Cursor Buffer

/// 读游标队列：append 与小额读取均摊 O(1)；消费到一定程度才压缩，避免每包 removeFirst 的 O(n) 搬移。
fileprivate struct ByteQueue {
    private var storage = Data()
    private var readOffset = 0

    var count: Int { storage.count - readOffset }
    var isEmpty: Bool { count == 0 }

    mutating func append(_ data: Data) {
        storage.append(data)
    }

    mutating func append(contentsOf bytes: ArraySlice<UInt8>) {
        storage.append(contentsOf: bytes)
    }

    func u32BE(at offset: Int) -> UInt32 {
        let i = storage.startIndex + readOffset + offset
        return (UInt32(storage[i]) << 24)
            | (UInt32(storage[i + 1]) << 16)
            | (UInt32(storage[i + 2]) << 8)
            | UInt32(storage[i + 3])
    }

    func byte(at offset: Int) -> UInt8 {
        storage[storage.startIndex + readOffset + offset]
    }

    func subdata(offset: Int, count: Int) -> Data {
        let start = storage.startIndex + readOffset + offset
        return Data(storage[start..<(start + count)])
    }

    func firstIndex(of byte: UInt8) -> Int? {
        let start = storage.startIndex + readOffset
        guard start < storage.endIndex else { return nil }
        for i in start..<storage.endIndex where storage[i] == byte {
            return i - start
        }
        return nil
    }

    mutating func consume(_ n: Int) {
        readOffset += n
        if readOffset == storage.count {
            storage.removeAll(keepingCapacity: true)
            readOffset = 0
        } else if readOffset >= 64 * 1024 && readOffset * 2 >= storage.count {
            storage = Data(storage[(storage.startIndex + readOffset)...])
            readOffset = 0
        }
    }

    mutating func takePrefix(_ n: Int) -> Data {
        let out = subdata(offset: 0, count: n)
        consume(n)
        return out
    }

    mutating func removeAll(keepingCapacity: Bool = true) {
        storage.removeAll(keepingCapacity: keepingCapacity)
        readOffset = 0
    }
}

// MARK: - Packet Cipher (None / AES-GCM / AES-CTR + HMAC-SHA2)

private enum PacketCipher {
    case none
    case aesGCM(AESGCMState)
    case aesCTR(AESCTRState)

    final class AESGCMState {
        let key: SymmetricKey
        var iv: [UInt8] // 12 bytes; last 8 bytes incremented BE per packet

        init(key: Data, iv: Data) {
            self.key = SymmetricKey(data: key)
            self.iv = Array(iv.prefix(12))
        }

        func nextNonce() throws -> AES.GCM.Nonce {
            let nonce = try AES.GCM.Nonce(data: iv)
            // Increment last 8 bytes big-endian (RFC 5647 §7.1)
            for i in stride(from: 11, through: 4, by: -1) {
                iv[i] &+= 1
                if iv[i] != 0 { break }
            }
            return nonce
        }
    }

    final class AESCTRState {
        let cryptor: CCCryptorRef
        let macKey: SymmetricKey
        let isSHA512: Bool
        let isETM: Bool
        var pendingLenBytes: Data? = nil
        var macLen: Int { isSHA512 ? 64 : 32 }

        init(key: Data, iv: Data, macKey: Data, isSHA512: Bool, isETM: Bool, isEncrypt: Bool) throws {
            var ref: CCCryptorRef?
            let op = isEncrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
            let status = key.withUnsafeBytes { kPtr in
                iv.withUnsafeBytes { ivPtr in
                    CCCryptorCreateWithMode(
                        op,
                        CCMode(kCCModeCTR),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCPadding(ccNoPadding),
                        ivPtr.baseAddress,
                        kPtr.baseAddress,
                        key.count,
                        nil, 0, 0,
                        CCModeOptions(kCCModeOptionCTR_BE),
                        &ref
                    )
                }
            }
            guard status == kCCSuccess, let cryptor = ref else {
                throw SSHKeyError.cryptoFailure("AES-CTR 初始化失败: \(status)")
            }
            self.cryptor = cryptor
            self.macKey = SymmetricKey(data: macKey)
            self.isSHA512 = isSHA512
            self.isETM = isETM
        }

        deinit {
            CCCryptorRelease(cryptor)
        }

        func crypt(_ data: Data) throws -> Data {
            var out = Data(count: data.count)
            let outCap = out.count
            var moved = 0
            let status = data.withUnsafeBytes { inPtr in
                out.withUnsafeMutableBytes { outPtr in
                    CCCryptorUpdate(cryptor, inPtr.baseAddress, data.count, outPtr.baseAddress, outCap, &moved)
                }
            }
            guard status == kCCSuccess else {
                throw SSHKeyError.cryptoFailure("AES-CTR 加解密失败: \(status)")
            }
            out.count = moved
            return out
        }

        func computeMAC(seq: UInt32, data: Data) -> Data {
            var seqBE = seq.bigEndian
            if isSHA512 {
                var mac = HMAC<SHA512>(key: macKey)
                withUnsafeBytes(of: &seqBE) { mac.update(data: $0) }
                mac.update(data: data)
                return Data(mac.finalize())
            } else {
                var mac = HMAC<SHA256>(key: macKey)
                withUnsafeBytes(of: &seqBE) { mac.update(data: $0) }
                mac.update(data: data)
                return Data(mac.finalize())
            }
        }
    }

    static func make(
        cipherName: String,
        macName: String,
        iv: Data,
        key: Data,
        macKey: Data,
        isEncrypt: Bool
    ) throws -> PacketCipher {
        switch cipherName {
        case "aes256-gcm@openssh.com":
            return .aesGCM(AESGCMState(key: key.prefix(32), iv: iv.prefix(12)))
        case "aes128-gcm@openssh.com":
            return .aesGCM(AESGCMState(key: key.prefix(16), iv: iv.prefix(12)))
        case "aes256-ctr", "aes128-ctr":
            guard !macName.isEmpty else {
                throw SSHKeyError.unsupportedAlgorithm("AES-CTR 缺少 MAC 算法")
            }
            let keyLen = cipherName == "aes256-ctr" ? 32 : 16
            let isSHA512 = macName.contains("512")
            let isETM = macName.contains("-etm@")
            let macLen = isSHA512 ? 64 : 32
            return .aesCTR(try AESCTRState(
                key: key.prefix(keyLen),
                iv: iv.prefix(16),
                macKey: macKey.prefix(macLen),
                isSHA512: isSHA512,
                isETM: isETM,
                isEncrypt: isEncrypt
            ))
        default:
            throw SSHKeyError.unsupportedAlgorithm(cipherName)
        }
    }

    private func randomPadding(_ count: Int) throws -> Data {
        guard count >= 0 else { throw SSHKeyError.invalidFormat("SSH padding 长度非法") }
        var pad = Data(count: count)
        if count > 0 {
            let status = pad.withUnsafeMutableBytes { raw -> Int32 in
                guard let base = raw.baseAddress else { return errSecParam }
                return SecRandomCopyBytes(kSecRandomDefault, count, base)
            }
            guard status == errSecSuccess else {
                throw SSHKeyError.cryptoFailure("SSH 随机填充生成失败：\(status)")
            }
        }
        return pad
    }

    private func paddingLength(payloadCount: Int, blockSize: Int, includeLengthField: Bool) -> Int {
        let base = (includeLengthField ? 4 : 0) + 1 + payloadCount
        var pad = blockSize - (base % blockSize)
        if pad < 4 { pad += blockSize }
        return pad
    }

    func encrypt(payload: Data, seq: UInt32) throws -> Data {
        switch self {
        case .none:
            let padLen = paddingLength(payloadCount: payload.count, blockSize: 8, includeLengthField: true)
            guard padLen >= 4, padLen <= 255 else {
                throw SSHKeyError.invalidFormat("SSH padding 长度非法")
            }
            let pktLen = UInt32(1 + payload.count + padLen)
            var out = Data(capacity: 4 + Int(pktLen))
            var be = pktLen.bigEndian
            withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
            out.append(UInt8(padLen))
            out.append(payload)
            out.append(try randomPadding(padLen))
            return out

        case .aesGCM(let state):
            let padLen = paddingLength(payloadCount: payload.count, blockSize: 16, includeLengthField: false)
            guard padLen >= 4, padLen <= 255 else {
                throw SSHKeyError.invalidFormat("SSH padding 长度非法")
            }
            let pktLen = UInt32(1 + payload.count + padLen)
            var aad = Data(count: 4)
            var be = pktLen.bigEndian
            withUnsafeBytes(of: &be) { aad.replaceSubrange(0..<4, with: $0) }

            var plain = Data(capacity: Int(pktLen))
            plain.append(UInt8(padLen))
            plain.append(payload)
            plain.append(try randomPadding(padLen))

            let nonce = try state.nextNonce()
            let sealed = try AES.GCM.seal(plain, using: state.key, nonce: nonce, authenticating: aad)
            var out = Data(capacity: 4 + sealed.ciphertext.count + 16)
            out.append(aad)
            out.append(sealed.ciphertext)
            out.append(sealed.tag)
            return out

        case .aesCTR(let state):
            let padLen = paddingLength(payloadCount: payload.count, blockSize: 16, includeLengthField: !state.isETM)
            guard padLen >= 4, padLen <= 255 else {
                throw SSHKeyError.invalidFormat("SSH padding 长度非法")
            }
            let pktLen = UInt32(1 + payload.count + padLen)
            var lenBytes = Data(count: 4)
            var be = pktLen.bigEndian
            withUnsafeBytes(of: &be) { lenBytes.replaceSubrange(0..<4, with: $0) }

            var body = Data(capacity: Int(pktLen))
            body.append(UInt8(padLen))
            body.append(payload)
            body.append(try randomPadding(padLen))

            if state.isETM {
                let encBody = try state.crypt(body)
                var macInput = Data(capacity: 4 + encBody.count)
                macInput.append(lenBytes)
                macInput.append(encBody)
                let tag = state.computeMAC(seq: seq, data: macInput)
                var out = macInput
                out.append(tag)
                return out
            } else {
                var plain = Data(capacity: 4 + body.count)
                plain.append(lenBytes)
                plain.append(body)
                let tag = state.computeMAC(seq: seq, data: plain)
                let enc = try state.crypt(plain)
                var out = enc
                out.append(tag)
                return out
            }
        }
    }

    func tryDecrypt(from buffer: inout ByteQueue, seq: UInt32) throws -> Data? {
        switch self {
        case .none:
            guard buffer.count >= 4 else { return nil }
            let pktLen = Int(buffer.u32BE(at: 0))
            guard pktLen >= 2, pktLen <= 350_000 else {
                throw SSHKeyError.invalidFormat("SSH 包长度异常 \(pktLen)")
            }
            guard buffer.count >= 4 + pktLen else { return nil }
            let padLen = Int(buffer.byte(at: 4))
            guard padLen >= 4, padLen < pktLen else { throw SSHKeyError.invalidFormat("SSH padding 非法") }
            let payload = buffer.subdata(offset: 5, count: pktLen - 1 - padLen)
            buffer.consume(4 + pktLen)
            return payload

        case .aesGCM(let state):
            guard buffer.count >= 4 else { return nil }
            let pktLen = Int(buffer.u32BE(at: 0))
            guard pktLen >= 2, pktLen <= 350_000 else {
                throw SSHKeyError.invalidFormat("SSH GCM 包长度异常 \(pktLen)")
            }
            let total = 4 + pktLen + 16
            guard buffer.count >= total else { return nil }
            let aad = buffer.subdata(offset: 0, count: 4)
            let ct = buffer.subdata(offset: 4, count: pktLen)
            let tag = buffer.subdata(offset: 4 + pktLen, count: 16)
            let nonce = try state.nextNonce()
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
            let plain = try AES.GCM.open(box, using: state.key, authenticating: aad)
            buffer.consume(total)
            guard !plain.isEmpty else { throw SSHKeyError.invalidFormat("SSH GCM 明文为空") }
            let padLen = Int(plain[plain.startIndex])
            guard padLen >= 4, padLen < plain.count else {
                throw SSHKeyError.invalidFormat("SSH GCM padding 非法")
            }
            return Data(plain[(plain.startIndex + 1)..<(plain.endIndex - padLen)])

        case .aesCTR(let state):
            if state.isETM {
                guard buffer.count >= 4 else { return nil }
                let pktLen = Int(buffer.u32BE(at: 0))
                guard pktLen >= 2, pktLen <= 350_000 else {
                    throw SSHKeyError.invalidFormat("SSH ETM 包长度异常 \(pktLen)")
                }
                let total = 4 + pktLen + state.macLen
                guard buffer.count >= total else { return nil }
                let macInput = buffer.subdata(offset: 0, count: 4 + pktLen)
                let rxTag = buffer.subdata(offset: 4 + pktLen, count: state.macLen)
                let expected = state.computeMAC(seq: seq, data: macInput)
                guard constantTimeEqual(rxTag, expected) else {
                    throw SSHKeyError.cryptoFailure("SSH ETM MAC 校验失败")
                }
                let encBody = buffer.subdata(offset: 4, count: pktLen)
                let plain = try state.crypt(encBody)
                buffer.consume(total)
                let padLen = Int(plain[plain.startIndex])
                guard padLen >= 4, padLen < plain.count else {
                    throw SSHKeyError.invalidFormat("SSH ETM padding 非法")
                }
                return Data(plain[(plain.startIndex + 1)..<(plain.endIndex - padLen)])
            } else {
                // Non-ETM: decrypt 4-byte length once and cache until full packet arrives
                if state.pendingLenBytes == nil {
                    guard buffer.count >= 4 else { return nil }
                    let encLen = buffer.subdata(offset: 0, count: 4)
                    state.pendingLenBytes = try state.crypt(encLen)
                }
                guard let lenBytes = state.pendingLenBytes else { return nil }
                let pktLen = Int(readU32BE(lenBytes, 0))
                guard pktLen >= 2, pktLen <= 350_000 else {
                    throw SSHKeyError.invalidFormat("SSH CTR 包长度异常 \(pktLen)")
                }
                let total = 4 + pktLen + state.macLen
                guard buffer.count >= total else { return nil }
                let encBody = buffer.subdata(offset: 4, count: pktLen)
                let rxTag = buffer.subdata(offset: 4 + pktLen, count: state.macLen)
                let plainBody = try state.crypt(encBody)
                state.pendingLenBytes = nil
                buffer.consume(total)

                var fullPlain = Data(capacity: 4 + plainBody.count)
                fullPlain.append(lenBytes)
                fullPlain.append(plainBody)
                let expected = state.computeMAC(seq: seq, data: fullPlain)
                guard constantTimeEqual(rxTag, expected) else {
                    throw SSHKeyError.cryptoFailure("SSH CTR MAC 校验失败")
                }
                let padLen = Int(plainBody[plainBody.startIndex])
                guard padLen >= 4, padLen < plainBody.count else {
                    throw SSHKeyError.invalidFormat("SSH CTR padding 非法")
                }
                return Data(plainBody[(plainBody.startIndex + 1)..<(plainBody.endIndex - padLen)])
            }
        }
    }

    private func readU32BE(_ d: Data, _ offset: Int) -> UInt32 {
        let i = d.startIndex + offset
        return (UInt32(d[i]) << 24)
            | (UInt32(d[i + 1]) << 16)
            | (UInt32(d[i + 2]) << 8)
            | UInt32(d[i + 3])
    }

    private func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }
}
