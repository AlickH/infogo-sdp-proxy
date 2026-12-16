import CryptoKit
import Darwin
import Foundation

// MARK: - Logging & Physical Interface Binding

private enum RTLLogger {
    private static let logPath: String? = {
        guard let raw = getenv("FLAME_REALITY_LOG") else { return nil }
        let s = String(cString: raw)
        return s.isEmpty ? nil : s
    }()

    static func write(_ message: @autoclosure () -> String) {
        guard let path = logPath else { return }
        let line = "\(Date()) [reality] \(message())\n"
        if let file = fopen(path, "a") {
            _ = line.withCString { fputs($0, file) }
            fclose(file)
        }
    }
}

private enum RTLPhysicalInterface {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var provider: (() -> UInt32)?

    static func setProvider(_ newProvider: (() -> UInt32)?) {
        lock.lock()
        provider = newProvider
        lock.unlock()
    }

    static func currentIndex() -> UInt32 {
        lock.lock()
        let fn = provider
        lock.unlock()
        return fn?() ?? 0
    }

    static func isPublicSockaddr(_ sa: UnsafePointer<sockaddr>) -> Bool {
        let family = Int32(sa.pointee.sa_family)
        if family == AF_INET {
            let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let v = UInt32(bigEndian: sin.sin_addr.s_addr)
            let a = (v >> 24) & 0xFF
            let b = (v >> 16) & 0xFF
            if a == 0 || a == 10 || a == 127 { return false }
            if a == 100 && (b >= 64 && b <= 127) { return false }
            if a == 169 && b == 254 { return false }
            if a == 172 && (b >= 16 && b <= 31) { return false }
            if a == 192 && b == 168 { return false }
            if a >= 224 { return false }
            return true
        }
        if family == AF_INET6 {
            let sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            return withUnsafeBytes(of: sin6.sin6_addr) { raw in
                guard raw.count == 16 else { return false }
                var allZero = true
                for i in 0..<15 where raw[i] != 0 {
                    allZero = false
                    break
                }
                if allZero && (raw[15] == 0 || raw[15] == 1) { return false }
                if (raw[0] & 0xFE) == 0xFC { return false }
                if raw[0] == 0xFE && (raw[1] & 0xC0) == 0x80 { return false }
                if raw[0] == 0xFF { return false }
                return true
            }
        }
        return false
    }
}

// MARK: - Internal TLS 1.3 Engine

private final class RTLSClient: @unchecked Sendable {
    private enum Phase: Int {
        case waitingServerHello = 0
        case waitingFlight = 1
        case ready = 2
        case failed = 3
    }

    private struct SendRequest {
        let end: UInt64
        let completion: RTLCompletion
    }

    private struct PendingPayload {
        let data: [UInt8]
        let completion: RTLCompletion
    }

    private static let maxRecord = 16384
    private static let readHighWatermark = 1 << 20
    private static let readLowWatermark = 512 << 10
    private static let maxHandshakeBufferBytes = 256 << 10
    private static let hrrRandom: [UInt8] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ]

    // 配置
    let host: String
    let port: UInt16
    let sni: String
    let serverPublicKey: [UInt8]
    let shortId: [UInt8]
    let alpn: [String]
    var plainMode: Bool
    let plainSkipVerify: Bool
    var plainPassword: String
    var profile: RTLHelloProfile = .default

    // 队列
    let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<ObjectIdentifier>()

    // 套接字与事件源
    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var writeSourceSuspended = true
    private var writeSourceActive = false
    private var timer: DispatchSourceTimer?
    private var readsPaused = false

    // 状态（shuttingDown / failed 在后台 connect 线程也会读取，用原子锁保护）
    private let stateLock = NSLock()
    private var _atomicClosed = false
    private var isAtomicClosed: Bool {
        stateLock.lock()
        let v = _atomicClosed
        stateLock.unlock()
        return v
    }
    private func markAtomicClosed() {
        stateLock.lock()
        _atomicClosed = true
        stateLock.unlock()
    }

    private var started = false
    var ready = false
    var failed = false
    var shuttingDown = false
    var rawRead = false
    var rawWrite = false
    private var phase: Phase = .waitingServerHello
    var failure: NSError?
    var negotiatedALPN: String = ""

    // 收发缓冲
    private var readBuf = [UInt8](repeating: 0, count: 65536)
    private var rxRaw: [UInt8] = []
    private var rxRawOff = 0
    private var shadowSocketRaw: [UInt8] = []
    private var shadowSocketRawOff = 0
    var shadowHMACInput: [UInt8] = []
    private var rxPlain: [UInt8] = []
    private var rxPlainOff = 0
    private var txRaw: [UInt8] = []
    private var txRawOff = 0
    private var txEnqueued: UInt64 = 0
    private var txWritten: UInt64 = 0
    private var sends: [SendRequest] = []
    private var sendsHead = 0
    private var pendingPayloads: [PendingPayload] = []
    private var readyCompletions: [RTLCompletion] = []

    private var pendingRead: RTLReadCompletion?
    private var pendingReadMax: UInt = 0
    private var rxEOF = false
    private var pendingFinishSend = false
    private var closeNotifySent = false
    private var writeShutDown = false
    var failureHandler: ((Error) -> Void)?

    // 握手状态
    private var gotEncryptedExtensions = false
    private var gotCertificate = false
    private var gotCertificateVerify = false
    private var hrrRetried = false
    private var hrrCipherSuite: RTLCipherSuite?
    /// HRR 指定的 selected_group（非 cookie-only 时持久化，最终 ServerHello 必须与之相同）。
    private var hrrPersistedGroup: UInt16?
    private var helloPlan: RTLHelloPlan?
    private var hello: [UInt8] = []
    private var helloRandom: [UInt8] = []
    private var authKey: [UInt8] = []
    private var transcript: [UInt8] = []
    private var hsBuffer: [UInt8] = []
    private var cipherSuite: RTLCipherSuite?
    private var clientHs = RTLTrafficKeys()
    private var serverHs = RTLTrafficKeys()
    private var clientApp = RTLTrafficKeys()
    private var serverApp = RTLTrafficKeys()
    private var clientAppSecret: [UInt8] = []
    private var serverAppSecret: [UInt8] = []
    private var ccsCount = 0
    private var clientFinishedKey: [UInt8] = []
    private var serverFinishedKey: [UInt8] = []
    private var handshakeSecret: [UInt8] = []
    private var serverEd25519: [UInt8] = []
    private var plainLeafDER: [UInt8]?
    var serverRandom: [UInt8] = []
    var plainHandshakeReceived: [UInt8] = []

    // Restls 回调
    var restlsMode = false
    var restlsSessionIdProvider: ((Data, Data) -> Data)?
    var restlsFirstRecordMaskProvider: ((Data) -> Data)?
    var restlsClientFinishedObserver: ((Data) -> Void)?
    private var restlsMaskApplied = false

    // JLS 回调
    var jlsMode = false
    private var jlsAuthenticated = false
    var jlsClientHelloRandomProvider: ((Data) -> Data?)?
    var jlsServerHelloAuthenticator: ((Data) -> Bool)?

    private var isFingerprintProfile: Bool {
        profile != .default && plainMode && !jlsMode && !restlsMode
    }

    init(
        host: String,
        port: UInt16,
        sni: String,
        publicKey: [UInt8],
        shortId: [UInt8],
        alpn: [String],
        plainMode: Bool = false,
        plainPassword: String = "",
        plainSkipVerify: Bool = false
    ) {
        self.host = host
        self.port = port
        self.sni = sni
        self.serverPublicKey = publicKey
        self.shortId = shortId
        self.alpn = alpn
        self.plainMode = plainMode
        self.plainPassword = plainPassword
        self.plainSkipVerify = plainSkipVerify
        self.queue = DispatchQueue(label: "com.alick.flame.reality")
        self.queue.setSpecific(key: queueKey, value: ObjectIdentifier(self))
    }

    deinit {
        teardown()
    }

    func onQueue() -> Bool {
        DispatchQueue.getSpecific(key: queueKey) == ObjectIdentifier(self)
    }

    // MARK: - Connection Setup

    func start() {
        guard !started, !failed, !shuttingDown else { return }
        started = true
        let hostCopy = host
        let portCopy = port

        DispatchQueue.global(qos: .utility).async { [self] in
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            var res: UnsafeMutablePointer<addrinfo>?
            let rc = hostCopy.withCString { hostC in
                String(portCopy).withCString { portC in
                    getaddrinfo(hostC, portC, &hints, &res)
                }
            }
            var foundFD: Int32 = -1
            var lastErrno: Int32 = 0
            if rc == 0, let first = res {
                let physIf = RTLPhysicalInterface.currentIndex()
                var ai: UnsafeMutablePointer<addrinfo>? = first
                while let current = ai {
                    if self.isAtomicClosed { break }
                    let info = current.pointee
                    let candidate = socket(info.ai_family, info.ai_socktype, info.ai_protocol)
                    if candidate < 0 {
                        lastErrno = errno
                        ai = info.ai_next
                        continue
                    }
                    let flags = fcntl(candidate, F_GETFL, 0)
                    if flags >= 0 {
                        _ = fcntl(candidate, F_SETFL, flags | O_NONBLOCK)
                    }
                    if physIf > 0, let sa = info.ai_addr, RTLPhysicalInterface.isPublicSockaddr(sa) {
                        var ifIdx = physIf
                        if info.ai_family == AF_INET {
                            _ = setsockopt(candidate, IPPROTO_IP, IP_BOUND_IF, &ifIdx, socklen_t(MemoryLayout<UInt32>.size))
                        } else if info.ai_family == AF_INET6 {
                            _ = setsockopt(candidate, IPPROTO_IPV6, IPV6_BOUND_IF, &ifIdx, socklen_t(MemoryLayout<UInt32>.size))
                        }
                    }
                    let cr = connect(candidate, info.ai_addr, info.ai_addrlen)
                    if cr == 0 {
                        foundFD = candidate
                        break
                    }
                    if errno == EINPROGRESS {
                        let connectTimeoutMs: Int32 = 10000
                        let pollStepMs: Int32 = 200
                        var elapsedMs: Int32 = 0
                        var connected = false
                        while elapsedMs < connectTimeoutMs {
                            if self.isAtomicClosed {
                                lastErrno = ECANCELED
                                break
                            }
                            var pfd = pollfd(fd: candidate, events: Int16(POLLOUT), revents: 0)
                            let pr = poll(&pfd, 1, pollStepMs)
                            if pr > 0 {
                                var soErr: Int32 = 0
                                var soLen = socklen_t(MemoryLayout<Int32>.size)
                                if getsockopt(candidate, SOL_SOCKET, SO_ERROR, &soErr, &soLen) == 0 && soErr == 0 {
                                    connected = true
                                } else {
                                    lastErrno = soErr != 0 ? soErr : ECONNREFUSED
                                }
                                break
                            } else if pr < 0 {
                                if errno == EINTR { continue }
                                lastErrno = errno
                                break
                            }
                            elapsedMs += pollStepMs
                        }
                        if connected {
                            foundFD = candidate
                            break
                        }
                        if elapsedMs >= connectTimeoutMs {
                            lastErrno = ETIMEDOUT
                        }
                    } else {
                        lastErrno = errno
                    }
                    close(candidate)
                    ai = info.ai_next
                }
                freeaddrinfo(first)
            }

            let finalFD = foundFD
            let finalErrno = lastErrno
            self.queue.async {
                if self.shuttingDown || self.failed {
                    if finalFD >= 0 { close(finalFD) }
                    return
                }
                if finalFD < 0 {
                    let reason = rc != 0
                        ? "域名解析失败"
                        : "连接 \(self.host):\(self.port) 失败: \(String(cString: strerror(finalErrno)))"
                    self.fail(rc != 0 ? .resolve : .socket, reason)
                    return
                }
                self.fd = finalFD
                self.setupTransport()
            }
        }
    }

    func startWithConnectedFD(_ connectedFD: Int32) {
        if started || failed || shuttingDown {
            if connectedFD >= 0 { close(connectedFD) }
            return
        }
        started = true
        guard connectedFD >= 0 else {
            fail(.config, "已连接字节流 fd 无效")
            return
        }
        fd = connectedFD
        setupTransport()
    }

    private func setupTransport() {
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        var addr = sockaddr_storage()
        var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let inetSocket = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &addrLen) == 0
                    && (Int32(sa.pointee.sa_family) == AF_INET || Int32(sa.pointee.sa_family) == AF_INET6)
            }
        }
        var one: Int32 = 1
        if inetSocket {
            _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        }
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var bufSize: Int32 = 2 * 1024 * 1024
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))

        let rSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        rSource.setEventHandler { [weak self] in
            self?.onReadable()
        }
        readSource = rSource
        rSource.resume()

        let wSource = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        wSource.setEventHandler { [weak self] in
            guard let self else { return }
            self.flush()
            if !self.failed, !self.shuttingDown,
               self.writeSourceActive, self.txRawOff == self.txRaw.count
            {
                self.writeSourceActive = false
                self.writeSourceSuspended = true
                self.writeSource?.suspend()
            }
        }
        writeSource = wSource
        writeSourceSuspended = true
        writeSourceActive = false

        let tSource = DispatchSource.makeTimerSource(queue: queue)
        tSource.schedule(deadline: .now() + .seconds(15))
        tSource.setEventHandler { [weak self] in
            self?.onTimer()
        }
        timer = tSource
        tSource.resume()

        beginHandshake()
    }

    // MARK: - Handshake Start

    private func beginHandshake() {
        guard var plan = RTLFingerprintBuilder.buildClientHello(sni: sni, alpn: alpn, profile: profile) else {
            fail(.handshake, "生成 ClientHello 失败")
            return
        }
        var ch = plan.message
        var chRandom = plan.random

        if restlsMode {
            let sidLenOffset = 4 + 2 + 32
            let sidOffset = sidLenOffset + 1
            guard let provider = restlsSessionIdProvider,
                  ch.count >= sidOffset + 32,
                  ch[sidLenOffset] == 32
            else {
                fail(.config, "Restls session_id 回调缺失或 ClientHello 结构异常")
                return
            }
            let sid = provider(Data(ch), Data(chRandom))
            guard sid.count == 32 else {
                fail(.config, "Restls session_id 必须是 32 字节")
                return
            }
            sid.withUnsafeBytes { raw in
                for i in 0..<32 { ch[sidOffset + i] = raw[i] }
            }
        } else if plainMode {
            let sidOffset = 4 + 2 + 32 + 1
            guard ch.count >= sidOffset + 32 else {
                fail(.handshake, "ShadowTLS ClientHello session_id 长度不足")
                return
            }
            if plainPassword.isEmpty {
                guard let sid = RTLByteOps.randomBytes(32) else {
                    fail(.handshake, "ShadowTLS session_id 随机失败")
                    return
                }
                for i in 0..<32 { ch[sidOffset + i] = sid[i] }
            } else {
                guard let rand28 = RTLByteOps.randomBytes(28) else {
                    fail(.handshake, "ShadowTLS session_id 随机失败")
                    return
                }
                for i in 0..<28 { ch[sidOffset + i] = rand28[i] }
                for i in 28..<32 { ch[sidOffset + i] = 0 }
                let mac = RTLCrypto.hmacSHA1(key: Array(plainPassword.utf8), chunks: [ch])
                guard mac.count >= 4 else {
                    fail(.handshake, "ShadowTLS session_id HMAC 失败")
                    return
                }
                for i in 0..<4 { ch[sidOffset + 28 + i] = mac[i] }
            }
        } else {
            guard let derivedAuthKey = RTLRealityAuth.sealSessionID(
                serverPublicKey: serverPublicKey,
                shortId: shortId,
                clientPrivateKey: plan.x25519Private,
                random: chRandom,
                hello: &ch
            ) else {
                fail(.handshake, "REALITY 认证参数计算失败")
                return
            }
            authKey = derivedAuthKey
            // 仅调试文件日志（FLAME_REALITY_LOG 未设置时不输出）：打印 AuthKey
            // 前 16 字节的 SHA-256 摘要前 8 字节，与服务端 xray 日志的前 16 字节对齐校验，
            // 不打印任何密钥原文。
            RTLLogger.write("authKeyDigest \(RTLByteOps.hexString(Array(RTLCrypto.sha256([Array(derivedAuthKey.prefix(16))]).prefix(8))))")
        }

        if jlsMode {
            let randomOffset = 4 + 2
            guard let provider = jlsClientHelloRandomProvider,
                  ch.count >= randomOffset + 32
            else {
                fail(.config, "JLS ClientHello random 回调缺失或 ClientHello 结构异常")
                return
            }
            var authHello = ch
            for i in 0..<32 { authHello[randomOffset + i] = 0 }
            guard let fakeRandom = provider(Data(authHello)), fakeRandom.count == 32 else {
                fail(.config, "JLS ClientHello random 必须是 32 字节")
                return
            }
            let fakeBytes = [UInt8](fakeRandom)
            for i in 0..<32 { ch[randomOffset + i] = fakeBytes[i] }
            chRandom = fakeBytes
        }

        plan.message = ch
        plan.random = chRandom
        helloPlan = plan
        hello = ch
        helloRandom = chRandom

        RTLLogger.write("shortId \(RTLByteOps.hexString(shortId))")
        RTLLogger.write("ClientHello \(hello.count) bytes")

        sendPlainRecord(type: 0x16, data: hello)
        sendPlainRecord(type: 0x14, data: [0x01])
        flush()
    }

    // MARK: - Failure, Cancel & Teardown

    func fail(_ code: RTLErrorCode, _ message: String) {
        guard !failed else { return }
        failed = true
        markAtomicClosed()
        phase = .failed
        let err = rtlMakeError(code, message)
        failure = err
        RTLLogger.write("failed: \(err.localizedDescription)")

        let readBlock = pendingRead
        pendingRead = nil
        pendingReadMax = 0
        readBlock?(nil, true, err)

        if let handler = failureHandler {
            failureHandler = nil
            handler(err)
        }

        let readyList = readyCompletions
        readyCompletions.removeAll()
        for completion in readyList {
            completion(err)
        }

        completePendingPayloads(with: err)
        completeSends(error: err, onlyWritten: false)
        teardown()
    }

    func cancel() {
        guard !shuttingDown else { return }
        shuttingDown = true
        markAtomicClosed()
        let err = rtlMakeError(.canceled, "连接已取消")

        let readBlock = pendingRead
        pendingRead = nil
        pendingReadMax = 0
        readBlock?(nil, true, err)

        let readyList = readyCompletions
        readyCompletions.removeAll()
        for completion in readyList {
            completion(err)
        }

        completePendingPayloads(with: err)
        completeSends(error: err, onlyWritten: false)
        teardown()
    }

    private func completePendingPayloads(with error: Error?) {
        let done = pendingPayloads
        pendingPayloads.removeAll()
        for item in done {
            item.completion(error)
        }
    }

    private func teardown() {
        if let r = readSource, readsPaused {
            readsPaused = false
            r.resume()
        }
        if let t = timer {
            t.cancel()
            timer = nil
        }
        if let r = readSource {
            r.cancel()
            readSource = nil
        }
        if let w = writeSource {
            if writeSourceSuspended {
                writeSourceSuspended = false
                w.resume()
            }
            writeSourceActive = false
            w.cancel()
            writeSource = nil
        }
        if fd >= 0 {
            close(fd)
            fd = -1
        }
        txRaw.removeAll(keepingCapacity: false)
        txRawOff = 0
        rxRaw.removeAll(keepingCapacity: false)
        rxRawOff = 0
        rxPlain.removeAll(keepingCapacity: false)
        rxPlainOff = 0
        shadowSocketRaw.removeAll(keepingCapacity: false)
        shadowSocketRawOff = 0
        plainHandshakeReceived.removeAll(keepingCapacity: false)
        shadowHMACInput.removeAll(keepingCapacity: false)
        hsBuffer.removeAll(keepingCapacity: false)
        transcript.removeAll(keepingCapacity: false)
    }

    private func onTimer() {
        guard !failed, !shuttingDown else { return }
        if !ready {
            fail(.handshakeTimeout, "TLS 握手超时")
        }
    }

    // MARK: - Read Pump

    private func unconsumedBytes() -> Int {
        (rxRaw.count - rxRawOff) + (rxPlain.count - rxPlainOff)
    }

    private func onReadable() {
        guard !failed, !shuttingDown, fd >= 0 else { return }
        var bytesReadThisEvent = 0
        while bytesReadThisEvent < (1 << 20) {
            if phase == .ready && unconsumedBytes() > Self.readHighWatermark {
                if !readsPaused, let r = readSource {
                    readsPaused = true
                    r.suspend()
                }
                break
            }
            let n = readBuf.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return recv(fd, base, raw.count, 0)
            }
            if n > 0 {
                bytesReadThisEvent += n
                let slice = readBuf[0..<n]
                if plainMode && !ready {
                    if !jlsMode && !isFingerprintProfile && !restlsMode {
                        plainHandshakeReceived.append(contentsOf: slice)
                    }
                    if plainPassword.isEmpty {
                        rxRaw.append(contentsOf: slice)
                    } else {
                        shadowSocketRaw.append(contentsOf: slice)
                    }
                } else {
                    rxRaw.append(contentsOf: slice)
                }
                if n < readBuf.count { break }
                continue
            }
            if n == 0 {
                rxEOF = true
                break
            }
            if errno == EAGAIN || errno == EWOULDBLOCK { break }
            fail(.socket, "读取失败: \(String(cString: strerror(errno)))")
            return
        }

        if rawRead {
            if rxRawOff < rxRaw.count {
                rxPlain.append(contentsOf: rxRaw[rxRawOff..<rxRaw.count])
                rxRaw.removeAll(keepingCapacity: true)
                rxRawOff = 0
            }
        } else if phase != .ready {
            processHandshake()
        }
        if failed { return }

        if !ready && rxEOF {
            fail(.connectionClosed, "对端在 TLS 握手完成前关闭了连接")
            return
        }
        flush()
        drainRead()
        updateReadBackpressure()
    }

    private func updateReadBackpressure() {
        guard let r = readSource else { return }
        let unconsumed = unconsumedBytes()
        if !readsPaused && unconsumed > Self.readHighWatermark {
            readsPaused = true
            r.suspend()
        } else if readsPaused && unconsumed <= Self.readLowWatermark {
            readsPaused = false
            r.resume()
        }
    }

    // MARK: - ShadowTLS v3 Handshake Unwrapping

    private func shadowUnwrapOneServerRecord() -> Bool {
        let off = shadowSocketRawOff
        guard off + 5 <= shadowSocketRaw.count else { return false }
        let type = shadowSocketRaw[off]
        let len = Int(RTLByteOps.readUInt16(shadowSocketRaw, at: off + 3))
        guard off + 5 + len <= shadowSocketRaw.count else { return false }

        if type != 0x17 || len <= 9 {
            rxRaw.append(contentsOf: shadowSocketRaw[off..<(off + 5 + len)])
            shadowSocketRawOff = off + 5 + len
            if shadowSocketRawOff == shadowSocketRaw.count {
                shadowSocketRaw.removeAll(keepingCapacity: true)
                shadowSocketRawOff = 0
            }
            return true
        }

        guard serverRandom.count == 32 else { return false }
        let pwdBytes = Array(plainPassword.utf8)
        let key = RTLCrypto.sha256([pwdBytes, serverRandom])
        let bodyStart = off + 5
        let macBytes = Array(shadowSocketRaw[bodyStart..<(bodyStart + 4)])
        var payload = Array(shadowSocketRaw[(bodyStart + 4)..<(bodyStart + len)])

        let computed = RTLCrypto.hmacSHA1(key: pwdBytes, chunks: [serverRandom, shadowHMACInput, payload])
        guard computed.count >= 4,
              RTLByteOps.constantTimeEqual(Array(computed[0..<4]), macBytes)
        else {
            fail(.handshake, "ShadowTLS v3 握手记录 HMAC 校验失败")
            return false
        }
        shadowHMACInput.append(contentsOf: payload)
        for i in 0..<payload.count {
            payload[i] ^= key[i % key.count]
        }
        rxRaw.append(0x17)
        rxRaw.append(0x03)
        rxRaw.append(0x03)
        rxRaw.append(UInt8((payload.count >> 8) & 0xff))
        rxRaw.append(UInt8(payload.count & 0xff))
        rxRaw.append(contentsOf: payload)

        shadowSocketRawOff = off + 5 + len
        if shadowSocketRawOff == shadowSocketRaw.count {
            shadowSocketRaw.removeAll(keepingCapacity: true)
            shadowSocketRawOff = 0
        }
        return true
    }

    // MARK: - TLS 1.3 Record & Handshake Processing

    private func processHandshake() {
        while !failed && phase != .ready {
            if plainMode && !plainPassword.isEmpty && rxRawOff == rxRaw.count {
                if !shadowUnwrapOneServerRecord() { break }
            }
            var progress = false
            if !processRecord(progress: &progress) { break }
            if !progress {
                if plainMode && !plainPassword.isEmpty && shadowUnwrapOneServerRecord() {
                    continue
                }
                break
            }
        }
        compactBuffers()
    }

    private func producePlaintext() {
        while !failed && phase == .ready && !rawRead && rxPlain.count == rxPlainOff {
            var progress = false
            if !processRecord(progress: &progress) { break }
            if !progress { break }
        }
        compactBuffers()
    }

    private func processRecord(progress: inout Bool) -> Bool {
        progress = false
        let available = rxRaw.count - rxRawOff
        guard available >= 5 else { return false }
        let recStart = rxRawOff
        let type = rxRaw[recStart]
        let length = Int(RTLByteOps.readUInt16(rxRaw, at: recStart + 3))
        if length > Self.maxRecord + 256 {
            fail(.protocol, "记录过长")
            return false
        }
        guard available >= 5 + length else { return false }
        let bodyStart = recStart + 5
        let bodyEnd = bodyStart + length

        if type == 0x14 { // ChangeCipherSpec
            guard length == 1 && rxRaw[bodyStart] == 0x01 else {
                fail(.protocol, "非法 ChangeCipherSpec 载荷")
                return false
            }
            ccsCount += 1
            guard ccsCount <= 32 else {
                fail(.protocol, "连续 ChangeCipherSpec 记录过多")
                return false
            }
            rxRawOff = bodyEnd
            progress = true
            return true
        }

        RTLLogger.write("record type=\(type) len=\(length) phase=\(phase.rawValue)")

        if phase == .ready || phase == .waitingFlight {
            guard let suite = cipherSuite else {
                fail(.protocol, "记录层密码套件未就绪")
                return false
            }
            let useAppKeys = (phase == .ready)
            let keys = useAppKeys ? serverApp : serverHs
            guard keys.valid else {
                fail(.protocol, "记录层密钥未就绪")
                return false
            }

            let aadSlice = rxRaw[recStart..<bodyStart]
            var unmaskedBody: [UInt8]?
            if restlsMode && phase == .waitingFlight && !restlsMaskApplied && type == 0x17 {
                guard let maskProvider = restlsFirstRecordMaskProvider,
                      serverRandom.count == 32
                else {
                    fail(.handshake, "Restls 首条记录 mask 回调缺失或 server random 异常")
                    return false
                }
                let mask = maskProvider(Data(serverRandom))
                guard mask.count >= 16 else {
                    fail(.config, "Restls 首条记录 mask 必须是 16 字节")
                    return false
                }
                var copy = Array(rxRaw[bodyStart..<bodyEnd])
                let maskLen = min(16, copy.count)
                mask.withUnsafeBytes { raw in
                    for i in 0..<maskLen { copy[i] ^= raw[i] }
                }
                unmaskedBody = copy
                restlsMaskApplied = true
            }

            let cipherSlice: ArraySlice<UInt8>
            if let unmasked = unmaskedBody {
                cipherSlice = unmasked[0..<unmasked.count]
            } else {
                cipherSlice = rxRaw[bodyStart..<bodyEnd]
            }

            guard keys.seq < UInt64.max else {
                fail(.protocol, "AEAD 接收序列号耗尽")
                return false
            }
            guard var plain = RTLCrypto.aeadOpen(
                suite.aead,
                key: keys.key,
                iv: keys.iv,
                seq: keys.seq,
                aad: aadSlice,
                ciphertextWithTag: cipherSlice
            ) else {
                fail(.handshake, "外层 TLS 记录解密失败")
                return false
            }
            if useAppKeys {
                serverApp.seq += 1
            } else {
                serverHs.seq += 1
            }

            var end = plain.count
            while end > 0 && plain[end - 1] == 0 { end -= 1 }
            guard end > 0 else {
                fail(.protocol, "记录内容为空")
                return false
            }
            let innerType = plain[end - 1]
            plain.removeSubrange((end - 1)..<plain.count)
            rxRawOff = bodyEnd
            progress = true

            if innerType == 0x16 {
                if hsBuffer.count + plain.count > Self.maxHandshakeBufferBytes {
                    fail(.protocol, "握手消息缓冲超过上限（\(Self.maxHandshakeBufferBytes) 字节）")
                    return false
                }
                hsBuffer.append(contentsOf: plain)
            } else if innerType == 0x17 {
                if phase == .ready {
                    rxPlain.append(contentsOf: plain)
                } else {
                    fail(.protocol, "握手期间收到应用数据")
                    return false
                }
            } else if innerType == 0x15 {
                let level = plain.count > 0 ? plain[0] : 0
                let desc = plain.count > 1 ? plain[1] : 0
                RTLLogger.write("alert level=\(level) desc=\(desc)")
                if desc == 0 {
                    rxEOF = true
                    return false
                }
                fail(.connectionClosed, "服务端 alert level=\(level) desc=\(desc)")
                return false
            } else {
                fail(.protocol, "未知的内层记录类型")
                return false
            }
        } else {
            if type == 0x15 {
                let level = length > 0 ? rxRaw[bodyStart] : 0
                let desc = length > 1 ? rxRaw[bodyStart + 1] : 0
                RTLLogger.write("握手阶段收到 alert level=\(level) desc=\(desc)")
                fail(.handshake, "服务端拒绝握手：alert level=\(level) desc=\(desc)")
                return false
            }
            if type != 0x16 {
                fail(.protocol, "握手前收到非握手记录")
                return false
            }
            if hsBuffer.count + length > Self.maxHandshakeBufferBytes {
                fail(.protocol, "握手消息缓冲超过上限（\(Self.maxHandshakeBufferBytes) 字节）")
                return false
            }
            hsBuffer.append(contentsOf: rxRaw[bodyStart..<bodyEnd])
            rxRawOff = bodyEnd
            progress = true
        }

        while hsBuffer.count >= 4 {
            let msgType = hsBuffer[0]
            if phase == .waitingServerHello && msgType != 0x02 {
                fail(.protocol, "ServerHello 之前收到非法握手消息")
                return false
            }
            let msgLen = Int(RTLByteOps.readUInt24(hsBuffer, at: 1))
            if 4 + msgLen > Self.maxHandshakeBufferBytes {
                fail(.protocol, "握手消息长度 \(msgLen) 超过上限（\(Self.maxHandshakeBufferBytes) 字节）")
                return false
            }
            guard hsBuffer.count >= 4 + msgLen else { break }
            let raw = Array(hsBuffer[0..<(4 + msgLen)])
            let body = Array(hsBuffer[4..<(4 + msgLen)])
            hsBuffer.removeSubrange(0..<(4 + msgLen))
            onHandshakeMessage(type: msgType, body: body, raw: raw)
            if failed { return false }
        }
        return true
    }

    private func onHandshakeMessage(type: UInt8, body: [UInt8], raw: [UInt8]) {
        RTLLogger.write("handshake message type=\(type) len=\(body.count)")
        switch type {
        case 0x02:
            onServerHello(body: body, raw: raw)
        case 0x08:
            onEncryptedExtensions(body: body)
            if !failed { transcript.append(contentsOf: raw) }
        case 0x0b:
            onCertificate(body: body)
            if !failed { transcript.append(contentsOf: raw) }
        case 0x0d:
            fail(.handshake, "服务端请求客户端证书（不支持）")
        case 0x0f:
            onCertificateVerify(body: body)
            if !failed { transcript.append(contentsOf: raw) }
        case 0x14:
            onFinished(body: body, raw: raw)
        case 0x04:
            guard phase == .ready else {
                fail(.protocol, "握手完成前收到非法的 NewSessionTicket")
                return
            }
            // 握手完成后的 NewSessionTicket：不计入 transcript
        case 0x18:
            onKeyUpdate(body: body)
        default:
            fail(.protocol, "未预期的握手消息 \(type)")
        }
    }

    private func onKeyUpdate(body: [UInt8]) {
        guard phase == .ready, let suite = cipherSuite, !serverAppSecret.isEmpty else {
            fail(.protocol, "未预期的 KeyUpdate")
            return
        }
        guard body.count == 1 else {
            fail(.protocol, "KeyUpdate 长度非法")
            return
        }
        let requestUpdate = body[0]
        guard requestUpdate == 0 || requestUpdate == 1 else {
            fail(.protocol, "KeyUpdate request_update 非法: \(requestUpdate)")
            return
        }
        let hashAlg = suite.hash
        let hashLen = hashAlg.digestLength
        let keyLen = suite.aead.keyLength

        serverAppSecret = RTLCrypto.expandLabel(hashAlg, secret: serverAppSecret, label: "traffic upd", context: [], length: hashLen)
        serverApp.key = RTLCrypto.expandLabel(hashAlg, secret: serverAppSecret, label: "key", context: [], length: keyLen)
        serverApp.iv = RTLCrypto.expandLabel(hashAlg, secret: serverAppSecret, label: "iv", context: [], length: 12)
        serverApp.seq = 0

        if requestUpdate == 1 && !clientAppSecret.isEmpty {
            let reply: [UInt8] = [0x18, 0x00, 0x00, 0x01, 0x00]
            sendEncryptedRecord(contentType: 0x16, useAppKeys: true, data: reply)
            if failed { return }
            clientAppSecret = RTLCrypto.expandLabel(hashAlg, secret: clientAppSecret, label: "traffic upd", context: [], length: hashLen)
            clientApp.key = RTLCrypto.expandLabel(hashAlg, secret: clientAppSecret, label: "key", context: [], length: keyLen)
            clientApp.iv = RTLCrypto.expandLabel(hashAlg, secret: clientAppSecret, label: "iv", context: [], length: 12)
            clientApp.seq = 0
            flush()
        }
    }

    private func onServerHello(body: [UInt8], raw: [UInt8]) {
        guard phase == .waitingServerHello else {
            fail(.protocol, "重复的 ServerHello")
            return
        }
        guard body.count >= 38 else {
            fail(.protocol, "ServerHello 过短")
            return
        }
        guard RTLByteOps.readUInt16(body, at: 0) == 0x0303 else {
            fail(.protocol, "ServerHello legacy_version 错误")
            return
        }

        let srvRandom = Array(body[2..<34])
        let isHRR = (srvRandom == Self.hrrRandom)

        if isHRR {
            handleHelloRetryRequest(body: body, raw: raw)
            return
        }

        if jlsMode {
            guard let auth = jlsServerHelloAuthenticator else {
                fail(.config, "JLS ServerHello 认证回调缺失")
                return
            }
            if !auth(Data(raw)) {
                fail(
                    .jlsAuth,
                    "JLS 认证失败：ServerHello.random 无法用 username/password 解开"
                        + "（密码错误、SNI 与服务端 jls-config.sni 不一致，或对端不是 JLS）"
                )
                return
            }
            jlsAuthenticated = true
            RTLLogger.write("JLS ServerHello 认证通过")
        }

        let sidLen = Int(body[34])
        guard 35 + sidLen + 3 <= body.count else {
            fail(.protocol, "ServerHello 长度错误")
            return
        }
        guard sidLen == 32,
              hello.count >= 71,
              Array(body[35..<(35 + 32)]) == Array(hello[39..<71])
        else {
            fail(.handshake, "ServerHello session_id 回显不匹配")
            return
        }

        serverRandom = srvRandom
        let csOff = 35 + sidLen
        let suiteRaw = RTLByteOps.readUInt16(body, at: csOff)
        guard body[csOff + 2] == 0 else {
            fail(.protocol, "ServerHello compression 非法")
            return
        }
        guard let suite = RTLCipherSuite(rawValue: suiteRaw) else {
            fail(.handshake, String(format: "服务端选了不支持的 cipher suite 0x%04x", suiteRaw))
            return
        }
        if let expectedSuite = hrrCipherSuite, suite.rawValue != expectedSuite.rawValue {
            fail(
                .handshake,
                String(format: "ServerHello cipher suite 0x%04x 与 HRR 选定的 0x%04x 不一致", suite.rawValue, expectedSuite.rawValue)
            )
            return
        }
        cipherSuite = suite

        var extOff = csOff + 3
        guard extOff + 2 <= body.count else {
            fail(.protocol, "ServerHello 扩展缺失")
            return
        }
        let extLen = Int(RTLByteOps.readUInt16(body, at: extOff))
        extOff += 2
        guard extOff + extLen <= body.count else {
            fail(.protocol, "ServerHello 扩展长度错误")
            return
        }

        var serverX25519Share: [UInt8]?
        var serverP256Share: [UInt8]?
        var serverHybridShare: [UInt8]?
        var versionOk = false
        let extEnd = extOff + extLen
        while extOff + 4 <= extEnd {
            let extType = RTLByteOps.readUInt16(body, at: extOff)
            let len = Int(RTLByteOps.readUInt16(body, at: extOff + 2))
            extOff += 4
            guard extOff + len <= extEnd else { break }
            if extType == 0x002b && len == 2 {
                versionOk = RTLByteOps.readUInt16(body, at: extOff) == 0x0304
            } else if extType == 0x0033 && len >= 4 {
                let group = RTLByteOps.readUInt16(body, at: extOff)
                let shareLen = Int(RTLByteOps.readUInt16(body, at: extOff + 2))
                if extOff + 4 + shareLen <= extEnd {
                    let sStart = extOff + 4
                    let sEnd = sStart + shareLen
                    if group == 0x001d && shareLen == 32 {
                        serverX25519Share = Array(body[sStart..<sEnd])
                    } else if group == 0x11ec && shareLen == RTLHybridKEMKeyPair.serverShareLength {
                        serverHybridShare = Array(body[sStart..<sEnd])
                    } else if group == 0x0017 && shareLen == 65 {
                        serverP256Share = Array(body[sStart..<sEnd])
                    }
                }
            }
            extOff += len
        }

        guard versionOk else {
            fail(.handshake, "服务端未选择 TLS 1.3")
            return
        }
        guard let plan = helloPlan else {
            fail(.handshake, "ClientHello 密钥上下文缺失")
            return
        }
        if let expectedGroup = hrrPersistedGroup {
            let groupMatches: Bool
            switch expectedGroup {
            case 0x001d: groupMatches = serverX25519Share != nil
            case 0x0017: groupMatches = serverP256Share != nil
            case 0x11ec: groupMatches = serverHybridShare != nil
            default: groupMatches = false
            }
            guard groupMatches else {
                fail(.handshake, String(format: "最终 ServerHello key_share 组与 HRR selected_group 0x%04x 不一致", expectedGroup))
                return
            }
        }

        let shared: [UInt8]
        if let hybridPair = plan.hybridKeyPair, let srvHybrid = serverHybridShare {
            do {
                shared = try hybridPair.decapsulate(serverShare: srvHybrid)
            } catch {
                fail(.handshake, "X25519MLKEM768 解封失败")
                return
            }
        } else if let srvX25519 = serverX25519Share {
            guard let peerPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: srvX25519),
                  let secret = try? plan.x25519Private.sharedSecretFromKeyAgreement(with: peerPub)
            else {
                fail(.handshake, "X25519 计算失败")
                return
            }
            shared = secret.withUnsafeBytes { Array($0) }
        } else if let srvP256 = serverP256Share, let p256Priv = plan.p256Private {
            guard let peerPub = try? P256.KeyAgreement.PublicKey(x963Representation: srvP256),
                  let secret = try? p256Priv.sharedSecretFromKeyAgreement(with: peerPub)
            else {
                fail(.handshake, "P-256 密钥协商失败")
                return
            }
            shared = secret.withUnsafeBytes { Array($0) }
        } else {
            fail(.handshake, plan.isHybrid
                 ? "服务端未提供 X25519MLKEM768 或 X25519 key share"
                 : "服务端未提供 X25519 key share")
            return
        }

        transcript.append(contentsOf: hello)
        transcript.append(contentsOf: raw)

        let hashAlg = suite.hash
        let hashLen = hashAlg.digestLength
        let zero = [UInt8](repeating: 0, count: hashLen)
        let early = RTLCrypto.hkdfExtract(hashAlg, salt: zero, ikm: zero)
        let emptyHash = RTLCrypto.shaDigest(hashAlg, data: [])
        let derived = RTLCrypto.expandLabel(hashAlg, secret: early, label: "derived", context: emptyHash, length: hashLen)
        handshakeSecret = RTLCrypto.hkdfExtract(hashAlg, salt: derived, ikm: shared)

        let chHash = RTLCrypto.shaDigest(hashAlg, data: transcript)
        let clientHsSecret = RTLCrypto.expandLabel(hashAlg, secret: handshakeSecret, label: "c hs traffic", context: chHash, length: hashLen)
        let serverHsSecret = RTLCrypto.expandLabel(hashAlg, secret: handshakeSecret, label: "s hs traffic", context: chHash, length: hashLen)
        clientFinishedKey = RTLCrypto.expandLabel(hashAlg, secret: clientHsSecret, label: "finished", context: [], length: hashLen)
        serverFinishedKey = RTLCrypto.expandLabel(hashAlg, secret: serverHsSecret, label: "finished", context: [], length: hashLen)

        let keyLen = suite.aead.keyLength
        clientHs.key = RTLCrypto.expandLabel(hashAlg, secret: clientHsSecret, label: "key", context: [], length: keyLen)
        clientHs.iv = RTLCrypto.expandLabel(hashAlg, secret: clientHsSecret, label: "iv", context: [], length: 12)
        clientHs.seq = 0
        clientHs.valid = true

        serverHs.key = RTLCrypto.expandLabel(hashAlg, secret: serverHsSecret, label: "key", context: [], length: keyLen)
        serverHs.iv = RTLCrypto.expandLabel(hashAlg, secret: serverHsSecret, label: "iv", context: [], length: 12)
        serverHs.seq = 0
        serverHs.valid = true

        phase = .waitingFlight
        RTLLogger.write(String(format: "ServerHello ok suite=0x%04x", suite.rawValue))
    }

    private func parseClientHelloGroups(_ ch: [UInt8]) -> (supported: Set<UInt16>, offeredShares: Set<UInt16>)? {
        // 4B handshake header + 2B legacy_version + 32B random + 1B sidLen
        guard ch.count >= 39 else { return nil }
        let sidLen = Int(ch[38])
        var off = 39 + sidLen
        guard off + 2 <= ch.count else { return nil }
        let csLen = Int(RTLByteOps.readUInt16(ch, at: off))
        off += 2 + csLen
        guard off + 1 <= ch.count else { return nil }
        let compLen = Int(ch[off])
        off += 1 + compLen
        guard off + 2 <= ch.count else { return nil }
        let extLen = Int(RTLByteOps.readUInt16(ch, at: off))
        off += 2
        guard off + extLen <= ch.count else { return nil }
        let extEnd = off + extLen

        var supported: Set<UInt16> = []
        var offeredShares: Set<UInt16> = []
        while off + 4 <= extEnd {
            let extType = RTLByteOps.readUInt16(ch, at: off)
            let len = Int(RTLByteOps.readUInt16(ch, at: off + 2))
            off += 4
            guard off + len <= extEnd else { return nil }
            if extType == 0x000a && len >= 2 {
                let listLen = Int(RTLByteOps.readUInt16(ch, at: off))
                guard 2 + listLen <= len, listLen % 2 == 0 else { return nil }
                var p = off + 2
                let listEnd = p + listLen
                while p + 2 <= listEnd {
                    supported.insert(RTLByteOps.readUInt16(ch, at: p))
                    p += 2
                }
            } else if extType == 0x0033 && len >= 2 {
                let sharesLen = Int(RTLByteOps.readUInt16(ch, at: off))
                guard 2 + sharesLen <= len else { return nil }
                var p = off + 2
                let sharesEnd = p + sharesLen
                while p + 4 <= sharesEnd {
                    let group = RTLByteOps.readUInt16(ch, at: p)
                    let keyLen = Int(RTLByteOps.readUInt16(ch, at: p + 2))
                    p += 4
                    guard p + keyLen <= sharesEnd else { return nil }
                    offeredShares.insert(group)
                    p += keyLen
                }
            }
            off += len
        }
        return (supported, offeredShares)
    }

    private func appendCookieToClientHello(_ originalHello: [UInt8], cookie: [UInt8]) -> [UInt8]? {
        guard originalHello.count >= 39, !cookie.isEmpty, cookie.count <= 0xFFFB else { return nil }
        let sidLen = Int(originalHello[38])
        var off = 39 + sidLen
        guard off + 2 <= originalHello.count else { return nil }
        let csLen = Int(RTLByteOps.readUInt16(originalHello, at: off))
        off += 2 + csLen
        guard off + 1 <= originalHello.count else { return nil }
        let compLen = Int(originalHello[off])
        off += 1 + compLen
        guard off + 2 <= originalHello.count else { return nil }
        let extLenOffset = off
        let oldExtLen = Int(RTLByteOps.readUInt16(originalHello, at: extLenOffset))
        let extStart = extLenOffset + 2
        let extEnd = extStart + oldExtLen
        guard extEnd == originalHello.count else { return nil }

        var cookieExt = [UInt8]()
        cookieExt.reserveCapacity(6 + cookie.count)
        RTLByteOps.appendUInt16(&cookieExt, 0x002c)
        RTLByteOps.appendUInt16(&cookieExt, UInt16(cookie.count + 2))
        RTLByteOps.appendUInt16(&cookieExt, UInt16(cookie.count))
        cookieExt.append(contentsOf: cookie)

        let newExtLen = oldExtLen + cookieExt.count
        guard newExtLen <= Int(UInt16.max) else { return nil }

        var ch2 = originalHello
        ch2.append(contentsOf: cookieExt)
        ch2[extLenOffset] = UInt8((newExtLen >> 8) & 0xFF)
        ch2[extLenOffset + 1] = UInt8(newExtLen & 0xFF)
        let newBodyLen = ch2.count - 4
        guard newBodyLen <= 0xFFFFFF else { return nil }
        ch2[1] = UInt8((newBodyLen >> 16) & 0xFF)
        ch2[2] = UInt8((newBodyLen >> 8) & 0xFF)
        ch2[3] = UInt8(newBodyLen & 0xFF)
        return ch2
    }

    private func handleHelloRetryRequest(body: [UInt8], raw: [UInt8]) {
        guard plainMode && !jlsMode && !restlsMode && !hrrRetried else {
            fail(.handshake, "服务端要求 HelloRetryRequest（不受支持）")
            return
        }
        let sidLen = Int(body[34])
        guard 35 + sidLen + 5 <= body.count else {
            fail(.protocol, "HelloRetryRequest 长度错误")
            return
        }
        let csOff = 35 + sidLen
        let suiteRaw = RTLByteOps.readUInt16(body, at: csOff)
        guard body[csOff + 2] == 0 else {
            fail(.protocol, "HelloRetryRequest compression 非法")
            return
        }
        guard let suite = RTLCipherSuite(rawValue: suiteRaw) else {
            fail(.handshake, String(format: "HRR 选了不支持的 cipher suite 0x%04x", suiteRaw))
            return
        }
        var extOff = csOff + 3
        let extLen = Int(RTLByteOps.readUInt16(body, at: extOff))
        extOff += 2
        guard extOff + extLen <= body.count else {
            fail(.protocol, "HRR 扩展长度错误")
            return
        }
        let extEnd = extOff + extLen
        var versionOk = false
        var selectedGroup: UInt16?
        var cookie: [UInt8]?
        while extOff + 4 <= extEnd {
            let extType = RTLByteOps.readUInt16(body, at: extOff)
            let len = Int(RTLByteOps.readUInt16(body, at: extOff + 2))
            extOff += 4
            guard extOff + len <= extEnd else { break }
            if extType == 0x002b && len == 2 {
                versionOk = RTLByteOps.readUInt16(body, at: extOff) == 0x0304
            } else if extType == 0x0033 && len == 2 {
                selectedGroup = RTLByteOps.readUInt16(body, at: extOff)
            } else if extType == 0x002c && len >= 2 {
                let cLen = Int(RTLByteOps.readUInt16(body, at: extOff))
                if 2 + cLen <= len {
                    cookie = Array(body[(extOff + 2)..<(extOff + 2 + cLen)])
                }
            }
            extOff += len
        }
        let hasCookie = (cookie?.isEmpty == false)
        guard versionOk, var plan = helloPlan else {
            fail(.handshake, "HRR 缺少有效的 TLS 1.3 版本或 ClientHello 上下文")
            return
        }
        guard selectedGroup != nil || hasCookie else {
            fail(.handshake, "HRR 既未指定 key_share 也未提供有效 cookie")
            return
        }

        let ch2: [UInt8]
        if let group = selectedGroup {
            guard let ch1Groups = parseClientHelloGroups(hello) else {
                fail(.handshake, "无法解析 ClientHello1 的 supported_groups / key_share")
                return
            }
            guard ch1Groups.supported.contains(group) else {
                fail(.handshake, String(format: "HRR 指定的组 0x%04x 不在 ClientHello1 supported_groups 中", group))
                return
            }
            guard !ch1Groups.offeredShares.contains(group) else {
                fail(.handshake, String(format: "HRR 指定的组 0x%04x 已在 ClientHello1 中发送", group))
                return
            }
            guard let rebuilt = RTLFingerprintBuilder.buildRetryClientHello(
                originalHello: hello,
                selectedGroup: group,
                cookie: cookie,
                sni: sni,
                alpn: alpn,
                plan: &plan
            ) else {
                fail(.handshake, String(format: "HRR 请求了不支持的组 0x%04x", group))
                return
            }
            ch2 = rebuilt
        } else if let cookieBytes = cookie, let patched = appendCookieToClientHello(hello, cookie: cookieBytes) {
            ch2 = patched
        } else {
            fail(.handshake, "构造 cookie-only HRR ClientHello2 失败")
            return
        }

        // RFC 8446 §4.4.1: message_hash(CH1) || HRR
        let ch1Hash = RTLCrypto.shaDigest(suite.hash, data: hello)
        var synthetic = [UInt8]()
        synthetic.reserveCapacity(4 + ch1Hash.count + raw.count)
        RTLByteOps.appendUInt8(&synthetic, 0xfe)
        RTLByteOps.appendUInt24(&synthetic, UInt32(ch1Hash.count))
        synthetic.append(contentsOf: ch1Hash)
        synthetic.append(contentsOf: raw)
        transcript = synthetic

        hrrRetried = true
        hrrCipherSuite = suite
        hrrPersistedGroup = selectedGroup
        plan.message = ch2
        helloPlan = plan
        hello = ch2
        RTLLogger.write(String(format: "HRR retry selectedGroup=0x%04x cookie=%dB ch2=%dB", selectedGroup ?? 0, cookie?.count ?? 0, ch2.count))
        sendPlainRecord(type: 0x16, data: ch2)
        flush()
    }

    private func onEncryptedExtensions(body: [UInt8]) {
        guard phase == .waitingFlight && !gotEncryptedExtensions else {
            fail(.protocol, "未预期的 EncryptedExtensions")
            return
        }
        guard body.count >= 2 else {
            fail(.protocol, "EncryptedExtensions 过短")
            return
        }
        let total = Int(RTLByteOps.readUInt16(body, at: 0))
        var off = 2
        guard off + total == body.count else {
            fail(.protocol, "EncryptedExtensions 扩展总长与消息长度不一致")
            return
        }
        let end = off + total
        while off + 4 <= end {
            let type = RTLByteOps.readUInt16(body, at: off)
            let len = Int(RTLByteOps.readUInt16(body, at: off + 2))
            off += 4
            guard off + len <= end else { break }
            if type == 0x0010 {
                guard len >= 3 else {
                    fail(.protocol, "EncryptedExtensions ALPN 扩展长度非法")
                    return
                }
                let listLen = Int(RTLByteOps.readUInt16(body, at: off))
                let q = off + 2
                guard listLen > 0, listLen == len - 2 else {
                    fail(.protocol, "EncryptedExtensions ALPN 列表长度非法")
                    return
                }
                let nameLen = Int(body[q])
                guard nameLen > 0, 1 + nameLen == listLen else {
                    fail(.protocol, "EncryptedExtensions ALPN 协议名格式非法")
                    return
                }
                let selectedALPN = String(decoding: body[(q + 1)..<(q + 1 + nameLen)], as: UTF8.self)
                guard alpn.contains(selectedALPN) else {
                    fail(.handshake, "服务端选择的 ALPN「\(selectedALPN)」不在客户端提供的列表中")
                    return
                }
                negotiatedALPN = selectedALPN
            }
            off += len
        }
        gotEncryptedExtensions = true
        RTLLogger.write("EncryptedExtensions alpn=\(negotiatedALPN)")
    }

    private func onCertificate(body: [UInt8]) {
        guard phase == .waitingFlight && gotEncryptedExtensions && !gotCertificate else {
            fail(.protocol, "未预期的 Certificate")
            return
        }
        guard body.count >= 4 else {
            fail(.protocol, "Certificate 过短")
            return
        }
        let ctxLen = Int(body[0])
        var off = 1 + ctxLen
        guard off + 3 <= body.count else {
            fail(.protocol, "Certificate 长度错误")
            return
        }
        let listLen = Int(RTLByteOps.readUInt24(body, at: off))
        off += 3
        guard off + listLen <= body.count else {
            fail(.protocol, "Certificate 列表越界")
            return
        }
        guard listLen >= 3 else {
            fail(.handshake, "服务端没有证书")
            return
        }
        let firstCertLen = Int(RTLByteOps.readUInt24(body, at: off))
        let firstCertStart = off + 3
        guard firstCertStart + firstCertLen <= body.count else {
            fail(.protocol, "证书越界")
            return
        }

        if plainMode {
            if jlsMode {
                guard jlsAuthenticated else {
                    fail(.jlsAuth, "JLS 未认证却收到证书")
                    return
                }
                gotCertificate = true
                RTLLogger.write("JLS 跳过伪装证书校验（JLS 已认证）")
                return
            }
            let purposeLabel: String
            if isFingerprintProfile {
                purposeLabel = "client-fingerprint(\(profile.rawValue))"
            } else if restlsMode {
                purposeLabel = "Restls"
            } else {
                purposeLabel = "ShadowTLS"
            }
            if plainSkipVerify {
                gotCertificate = true
                RTLLogger.write("\(purposeLabel) 跳过目标证书校验（skip-cert-verify）")
                return
            }

            var ders: [[UInt8]] = []
            var cursor = off
            let listEnd = off + listLen
            while cursor + 3 <= listEnd {
                let derLen = Int(RTLByteOps.readUInt24(body, at: cursor))
                cursor += 3
                guard cursor + derLen + 2 <= listEnd else {
                    fail(.protocol, "ShadowTLS 证书列表越界")
                    return
                }
                ders.append(Array(body[cursor..<(cursor + derLen)]))
                cursor += derLen
                let extLen = Int(RTLByteOps.readUInt16(body, at: cursor))
                cursor += 2
                guard cursor + extLen <= listEnd else {
                    fail(.protocol, "ShadowTLS 证书扩展越界")
                    return
                }
                cursor += extLen
            }

            let verifyHost = (isFingerprintProfile && sni.isEmpty) ? host : sni
            if let reason = RTLCertVerifier.verifyChain(ders: ders, hostname: verifyHost) {
                fail(.handshake, "\(purposeLabel) 目标站点证书校验失败：\(reason)")
            } else {
                plainLeafDER = ders.first
                gotCertificate = true
                RTLLogger.write("\(purposeLabel) 目标站点证书链校验通过 host=\(verifyHost)")
            }
            return
        }

        let leafDER = Array(body[firstCertStart..<(firstCertStart + firstCertLen)])
        switch RTLRealityAuth.verifyEphemeralCert(der: leafDER, authKey: authKey) {
        case .valid(let edPub):
            serverEd25519 = edPub
            gotCertificate = true
            RTLLogger.write("REALITY 临时证书校验通过")
        case .realCert:
            fail(.realityAuth, "REALITY 认证失败：收到真实证书（可能是中间人、被重放或 shortId/公钥不匹配）")
        case .parseError:
            fail(.handshake, "临时证书解析失败")
        }
    }

    private func onCertificateVerify(body: [UInt8]) {
        guard phase == .waitingFlight && gotCertificate && !gotCertificateVerify else {
            fail(.protocol, "未预期的 CertificateVerify")
            return
        }
        guard let suite = cipherSuite else {
            fail(.protocol, "密码套件未就绪")
            return
        }

        if plainMode {
            if jlsMode {
                guard jlsAuthenticated else {
                    fail(.jlsAuth, "JLS 未认证却收到 CertificateVerify")
                    return
                }
                gotCertificateVerify = true
                RTLLogger.write("JLS 跳过 CertificateVerify 签名校验（JLS 已认证）")
                return
            }
            if plainSkipVerify {
                gotCertificateVerify = true
                return
            }
            guard let leafDER = plainLeafDER else {
                fail(.handshake, "没有叶证书，无法校验 CertificateVerify")
                return
            }
            guard body.count >= 4 else {
                fail(.protocol, "CertificateVerify 过短")
                return
            }
            let scheme = RTLByteOps.readUInt16(body, at: 0)
            let sigLen = Int(RTLByteOps.readUInt16(body, at: 2))
            guard body.count >= 4 + sigLen else {
                fail(.protocol, "CertificateVerify 越界")
                return
            }
            let content = makeCertificateVerifyContent(hashAlg: suite.hash)
            let sig = Array(body[4..<(4 + sigLen)])
            if let reason = RTLCertVerifier.verifyCertificateVerify(
                leafDER: leafDER, scheme: scheme, content: content, signature: sig
            ) {
                fail(.handshake, "CertificateVerify 失败：\(reason)")
            } else {
                gotCertificateVerify = true
                RTLLogger.write(String(format: "CertificateVerify 签名校验通过 scheme=0x%04x", scheme))
            }
            return
        }

        guard body.count >= 4, serverEd25519.count == 32 else {
            fail(.protocol, "CertificateVerify 格式错误")
            return
        }
        let scheme = RTLByteOps.readUInt16(body, at: 0)
        let sigLen = Int(RTLByteOps.readUInt16(body, at: 2))
        guard sigLen == 64, body.count == 4 + 64 else {
            fail(.protocol, "CertificateVerify 签名长度非法")
            return
        }
        guard scheme == 0x0807 else {
            fail(.handshake, String(format: "不支持的签名算法 0x%04x", scheme))
            return
        }
        let content = makeCertificateVerifyContent(hashAlg: suite.hash)
        let sig = Array(body[4..<(4 + 64)])
        guard RTLCertVerifier.verifyEd25519(publicKey: serverEd25519, content: content, signature: sig) else {
            fail(.handshake, "CertificateVerify 签名校验失败")
            return
        }
        gotCertificateVerify = true
        RTLLogger.write("CertificateVerify ok")
    }

    private func makeCertificateVerifyContent(hashAlg: RTLHashAlgorithm) -> [UInt8] {
        var content = [UInt8](repeating: 0x20, count: 64)
        content.append(contentsOf: "TLS 1.3, server CertificateVerify".utf8)
        content.append(0x00)
        content.append(contentsOf: RTLCrypto.shaDigest(hashAlg, data: transcript))
        return content
    }

    private func onFinished(body: [UInt8], raw: [UInt8]) {
        guard phase == .waitingFlight else {
            fail(.protocol, "未预期的 Finished")
            return
        }
        guard gotEncryptedExtensions && gotCertificate && gotCertificateVerify else {
            fail(.handshake, "握手消息序列不完整（缺少证书或签名校验）")
            return
        }
        guard let suite = cipherSuite else {
            fail(.protocol, "密码套件未就绪")
            return
        }
        let hashAlg = suite.hash
        guard body.count == hashAlg.digestLength else {
            fail(.handshake, "Finished 长度错误")
            return
        }
        let hash = RTLCrypto.shaDigest(hashAlg, data: transcript)
        let expected = RTLCrypto.hmacDigest(hashAlg, key: serverFinishedKey, data: hash)
        guard RTLByteOps.constantTimeEqual(expected, body) else {
            fail(.handshake, "服务端 Finished 校验失败")
            return
        }
        transcript.append(contentsOf: raw)

        let hashAp = RTLCrypto.shaDigest(hashAlg, data: transcript)
        let clientVerify = RTLCrypto.hmacDigest(hashAlg, key: clientFinishedKey, data: hashAp)
        var finished = [UInt8]()
        finished.reserveCapacity(4 + clientVerify.count)
        RTLByteOps.appendUInt8(&finished, 0x14)
        RTLByteOps.appendUInt24(&finished, UInt32(clientVerify.count))
        finished.append(contentsOf: clientVerify)

        let finishedRecordStart = txRaw.count
        sendEncryptedRecord(contentType: 0x16, useAppKeys: false, data: finished)
        if failed { return }
        if restlsMode, let observer = restlsClientFinishedObserver, txRaw.count > finishedRecordStart {
            let record = Data(txRaw[finishedRecordStart..<txRaw.count])
            observer(record)
        }
        transcript.append(contentsOf: finished)

        deriveApplicationKeys(transcriptHash: hashAp, suite: suite)
        if failed { return }

        phase = .ready
        ready = true
        if (plainMode || restlsMode) && !jlsMode && !isFingerprintProfile {
            rawRead = true
            rawWrite = true
        }
        if let t = timer {
            t.cancel()
            timer = nil
        }

        // 释放握手期临时缓冲与密钥材料（保留 plainHandshakeReceived / shadowHMACInput / serverRandom 供上层读取）
        helloPlan = nil
        hrrCipherSuite = nil
        hrrPersistedGroup = nil
        hello.removeAll(keepingCapacity: false)
        helloRandom.removeAll(keepingCapacity: false)
        authKey.removeAll(keepingCapacity: false)
        transcript.removeAll(keepingCapacity: false)
        hsBuffer.removeAll(keepingCapacity: false)
        handshakeSecret.removeAll(keepingCapacity: false)
        clientFinishedKey.removeAll(keepingCapacity: false)
        serverFinishedKey.removeAll(keepingCapacity: false)
        serverEd25519.removeAll(keepingCapacity: false)
        plainLeafDER = nil

        RTLLogger.write("handshake complete")

        let readyList = readyCompletions
        readyCompletions.removeAll()
        for completion in readyList {
            completion(nil)
        }

        let queued = pendingPayloads
        pendingPayloads.removeAll()
        for idx in 0..<queued.count {
            let payload = queued[idx]
            appendPayload(payload.data, completion: payload.completion)
            if failed {
                if idx + 1 < queued.count {
                    for rem in queued[(idx + 1)...] {
                        rem.completion(failure)
                    }
                }
                return
            }
        }
        flush()
    }

    private func deriveApplicationKeys(transcriptHash: [UInt8], suite: RTLCipherSuite) {
        let hashAlg = suite.hash
        let hashLen = hashAlg.digestLength
        let zero = [UInt8](repeating: 0, count: hashLen)
        let emptyHash = RTLCrypto.shaDigest(hashAlg, data: [])
        let derived = RTLCrypto.expandLabel(hashAlg, secret: handshakeSecret, label: "derived", context: emptyHash, length: hashLen)
        let master = RTLCrypto.hkdfExtract(hashAlg, salt: derived, ikm: zero)
        let clientAppSecret = RTLCrypto.expandLabel(hashAlg, secret: master, label: "c ap traffic", context: transcriptHash, length: hashLen)
        let serverAppSecret = RTLCrypto.expandLabel(hashAlg, secret: master, label: "s ap traffic", context: transcriptHash, length: hashLen)
        self.clientAppSecret = clientAppSecret
        self.serverAppSecret = serverAppSecret

        let keyLen = suite.aead.keyLength
        clientApp.key = RTLCrypto.expandLabel(hashAlg, secret: clientAppSecret, label: "key", context: [], length: keyLen)
        clientApp.iv = RTLCrypto.expandLabel(hashAlg, secret: clientAppSecret, label: "iv", context: [], length: 12)
        clientApp.seq = 0
        clientApp.valid = true

        serverApp.key = RTLCrypto.expandLabel(hashAlg, secret: serverAppSecret, label: "key", context: [], length: keyLen)
        serverApp.iv = RTLCrypto.expandLabel(hashAlg, secret: serverAppSecret, label: "iv", context: [], length: 12)
        serverApp.seq = 0
        serverApp.valid = true
    }

    // MARK: - Write Pump

    private func sendPlainRecord(type: UInt8, data: [UInt8]) {
        var off = 0
        repeat {
            let chunk = min(data.count - off, Self.maxRecord)
            txRaw.append(type)
            txRaw.append(0x03)
            txRaw.append(0x03)
            txRaw.append(UInt8((chunk >> 8) & 0xff))
            txRaw.append(UInt8(chunk & 0xff))
            if chunk > 0 {
                txRaw.append(contentsOf: data[off..<(off + chunk)])
            }
            txEnqueued &+= UInt64(5 + chunk)
            off += chunk
        } while off < data.count
    }

    private func sendEncryptedRecord(contentType: UInt8, useAppKeys: Bool, data: [UInt8]) {
        guard let suite = cipherSuite else {
            fail(.handshake, "记录加密失败：密码套件未就绪")
            return
        }
        var off = 0
        repeat {
            let chunk = min(data.count - off, Self.maxRecord)
            var inner = [UInt8]()
            inner.reserveCapacity(chunk + 1)
            if chunk > 0 {
                inner.append(contentsOf: data[off..<(off + chunk)])
            }
            inner.append(contentType)
            let sealedLen = inner.count + 16
            let header: [UInt8] = [
                0x17, 0x03, 0x03,
                UInt8((sealedLen >> 8) & 0xff),
                UInt8(sealedLen & 0xff),
            ]
            let keys = useAppKeys ? clientApp : clientHs
            guard keys.seq < UInt64.max else {
                fail(.protocol, "AEAD 发送序列号耗尽")
                return
            }
            guard let sealed = RTLCrypto.aeadSeal(
                suite.aead,
                key: keys.key,
                iv: keys.iv,
                seq: keys.seq,
                aad: header,
                plaintext: inner
            ) else {
                fail(.handshake, "记录加密失败")
                return
            }
            if useAppKeys {
                clientApp.seq += 1
            } else {
                clientHs.seq += 1
            }
            txRaw.append(contentsOf: header)
            txRaw.append(contentsOf: sealed)
            txEnqueued &+= UInt64(5 + sealed.count)
            off += chunk
        } while off < data.count
    }

    func enqueueSend(_ data: [UInt8], completion: @escaping RTLCompletion) {
        if failed || shuttingDown {
            completion(failure ?? rtlMakeError(.connectionClosed, "连接已关闭"))
            return
        }
        if !ready {
            pendingPayloads.append(PendingPayload(data: data, completion: completion))
            return
        }
        appendPayload(data, completion: completion)
        if failed { return }
        flush()
    }

    private func appendPayload(_ data: [UInt8], completion: @escaping RTLCompletion) {
        if failed {
            completion(failure)
            return
        }
        if rawWrite {
            txRaw.append(contentsOf: data)
            txEnqueued &+= UInt64(data.count)
        } else {
            sendEncryptedRecord(contentType: 0x17, useAppKeys: true, data: data)
            if failed {
                completion(failure)
                return
            }
        }
        sends.append(SendRequest(end: txEnqueued, completion: completion))
    }

    func flush() {
        guard !failed, !shuttingDown, fd >= 0 else { return }
        while txRawOff < txRaw.count {
            let remaining = txRaw.count - txRawOff
            let n = txRaw.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return send(fd, base.advanced(by: txRawOff), remaining, 0)
            }
            if n > 0 {
                txRawOff += n
                txWritten = UInt64(txRawOff)
                completeSends(error: nil, onlyWritten: true)
                continue
            }
            if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                if let w = writeSource, !writeSourceActive {
                    writeSourceActive = true
                    if writeSourceSuspended {
                        writeSourceSuspended = false
                        w.resume()
                    }
                }
                return
            }
            fail(.socket, "写入失败: \(String(cString: strerror(errno)))")
            return
        }
        compactBuffers()
        maybeFinishSend()
    }

    func requestFinishSend() {
        guard !failed, !shuttingDown else { return }
        pendingFinishSend = true
        flush()
        maybeFinishSend()
    }

    private func maybeFinishSend() {
        guard pendingFinishSend, !writeShutDown, !failed, !shuttingDown, fd >= 0 else { return }
        guard phase == .ready, pendingPayloads.isEmpty, txRawOff == txRaw.count else { return }
        if !rawWrite && !closeNotifySent && clientApp.valid {
            closeNotifySent = true
            sendEncryptedRecord(contentType: 0x15, useAppKeys: true, data: [1, 0])
            if !failed { flush() }
            return
        }
        writeShutDown = true
        shutdown(fd, SHUT_WR)
    }

    private func compactBuffers() {
        if txRawOff == txRaw.count {
            let keepCap = txRaw.capacity <= (64 << 10)
            txRaw.removeAll(keepingCapacity: keepCap)
            txRawOff = 0
            if sendsHead >= sends.count {
                sends.removeAll(keepingCapacity: false)
                sendsHead = 0
                txWritten = 0
                txEnqueued = 0
            }
        }
        if rxRawOff == rxRaw.count {
            let keepCap = rxRaw.capacity <= (64 << 10)
            rxRaw.removeAll(keepingCapacity: keepCap)
            rxRawOff = 0
        } else if rxRawOff > (256 << 10) {
            rxRaw.removeSubrange(0..<rxRawOff)
            rxRawOff = 0
        }
        if rxPlainOff == rxPlain.count {
            let keepCap = rxPlain.capacity <= (64 << 10)
            rxPlain.removeAll(keepingCapacity: keepCap)
            rxPlainOff = 0
        } else if rxPlainOff > (256 << 10) {
            rxPlain.removeSubrange(0..<rxPlainOff)
            rxPlainOff = 0
        }
    }

    private func completeSends(error: Error?, onlyWritten: Bool) {
        var done: [SendRequest] = []
        if error != nil || !onlyWritten {
            if sendsHead < sends.count {
                done = Array(sends[sendsHead..<sends.count])
            }
            sends.removeAll(keepingCapacity: false)
            sendsHead = 0
        } else {
            while sendsHead < sends.count && sends[sendsHead].end <= txWritten {
                done.append(sends[sendsHead])
                sendsHead += 1
            }
            if sendsHead == sends.count {
                sends.removeAll(keepingCapacity: true)
                sendsHead = 0
            } else if sendsHead > 64 && sendsHead * 2 >= sends.count {
                sends.removeSubrange(0..<sendsHead)
                sendsHead = 0
            }
        }
        for req in done {
            req.completion(error)
        }
    }

    // MARK: - Receive / WhenReady / Raw Switch / Restls Decrypt

    func enqueueWhenReady(_ completion: @escaping RTLCompletion) {
        if failed {
            completion(failure ?? rtlMakeError(.connectionClosed, "连接已关闭"))
            return
        }
        if shuttingDown {
            completion(rtlMakeError(.canceled, "连接已取消"))
            return
        }
        if ready {
            completion(nil)
            return
        }
        readyCompletions.append(completion)
    }

    func enqueueReceive(maximumLength: UInt, completion: @escaping RTLReadCompletion) {
        if pendingRead != nil {
            completion(nil, true, rtlMakeError(.protocol, "另一个 receive 还在途"))
            return
        }
        if failed {
            completion(nil, true, failure ?? rtlMakeError(.connectionClosed, "连接已关闭"))
            return
        }
        if shuttingDown {
            completion(nil, true, rtlMakeError(.canceled, "连接已取消"))
            return
        }
        pendingRead = completion
        pendingReadMax = maximumLength
        drainRead()
    }

    private func drainRead() {
        guard let block = pendingRead else { return }
        if rxPlain.count == rxPlainOff && phase == .ready && !rawRead {
            producePlaintext()
        }
        let available = rxPlain.count - rxPlainOff
        if available > 0 {
            let take = min(available, Int(pendingReadMax))
            if take == 0 { return }
            let data = Data(rxPlain[rxPlainOff..<(rxPlainOff + take)])
            rxPlainOff += take
            compactBuffers()
            pendingRead = nil
            pendingReadMax = 0
            let hasPendingRaw = !rawRead && rxRawOff < rxRaw.count
            let eof = rxPlain.isEmpty && !hasPendingRaw && rxEOF
            updateReadBackpressure()
            block(data, eof, nil)
            return
        }
        if failed {
            pendingRead = nil
            pendingReadMax = 0
            block(nil, true, failure)
            return
        }
        if rxEOF {
            pendingRead = nil
            pendingReadMax = 0
            block(nil, true, nil)
        }
    }

    func switchToRawReadAndTakeLeftover() -> Data {
        var leftover = Data()
        if rxPlainOff < rxPlain.count {
            leftover.append(contentsOf: rxPlain[rxPlainOff..<rxPlain.count])
            rxPlain.removeAll(keepingCapacity: false)
            rxPlainOff = 0
        }
        if rxRawOff < rxRaw.count {
            leftover.append(contentsOf: rxRaw[rxRawOff..<rxRaw.count])
            rxRaw.removeAll(keepingCapacity: false)
            rxRawOff = 0
        }
        if shadowSocketRawOff < shadowSocketRaw.count {
            leftover.append(contentsOf: shadowSocketRaw[shadowSocketRawOff..<shadowSocketRaw.count])
            shadowSocketRaw.removeAll(keepingCapacity: false)
            shadowSocketRawOff = 0
        }
        rawRead = true
        updateReadBackpressure()
        return leftover
    }

    func decryptServerAppRecord(_ record: Data) -> (plain: Data, innerType: UInt8)? {
        guard record.count >= 5, serverApp.valid, serverApp.seq < UInt64.max, let suite = cipherSuite else { return nil }
        let payloadLen = Int(RTLByteOps.readUInt16(record, at: 3))
        guard record.count == 5 + payloadLen else { return nil }
        let bytes = [UInt8](record)
        guard let plain = RTLCrypto.aeadOpen(
            suite.aead,
            key: serverApp.key,
            iv: serverApp.iv,
            seq: serverApp.seq,
            aad: bytes[0..<5],
            ciphertextWithTag: bytes[5..<(5 + payloadLen)]
        ) else { return nil }
        serverApp.seq += 1
        var end = plain.count
        while end > 0 && plain[end - 1] == 0 { end -= 1 }
        guard end > 0 else { return nil }
        let innerType = plain[end - 1]
        return (Data(plain[0..<(end - 1)]), innerType)
    }
}

private struct RTLUncheckedBox<T>: @unchecked Sendable {
    let value: T
}

// MARK: - Public RealityTLSStream API (100% Swift-side Compatible with RealityTLS.h)

public final class RealityTLSStream: NSObject, @unchecked Sendable {
    private let impl: RTLSClient

    public static func setDefaultPhysicalInterfaceProvider(_ provider: (() -> UInt32)?) {
        RTLPhysicalInterface.setProvider(provider)
    }

    private static func normalizeALPN(_ alpn: [String]?) -> [String] {
        let filtered = (alpn ?? []).filter { !$0.isEmpty && $0.utf8.count <= 255 }
        return filtered.isEmpty ? ["h2", "http/1.1"] : filtered
    }

    // 1. REALITY（默认启用 X25519MLKEM768 混合 key_share）
    public convenience init(
        host: String,
        port: UInt16,
        sni: String?,
        publicKey: Data,
        shortId: Data?,
        alpn: [String]?
    ) {
        self.init(
            host: host,
            port: port,
            sni: sni,
            publicKey: publicKey,
            shortId: shortId,
            alpn: alpn,
            preferHybridKeyShare: true
        )
    }

    // 2. REALITY（显式控制是否启用 X25519MLKEM768 混合 key_share）
    public init(
        host: String,
        port: UInt16,
        sni: String?,
        publicKey: Data,
        shortId: Data?,
        alpn: [String]?,
        preferHybridKeyShare: Bool
    ) {
        let client = RTLSClient(
            host: host,
            port: port,
            sni: sni ?? "",
            publicKey: [UInt8](publicKey),
            shortId: shortId.map { [UInt8]($0) } ?? [],
            alpn: Self.normalizeALPN(alpn)
        )
        if preferHybridKeyShare {
            client.profile = .chrome133
        }
        self.impl = client
        super.init()
        client.queue.async { client.start() }
    }

    // 3. REALITY over 已连接 fd（链式拨号 / socketpair）
    public init(
        connectedFD: Int32,
        sni: String?,
        publicKey: Data,
        shortId: Data?,
        alpn: [String]?
    ) {
        let client = RTLSClient(
            host: "",
            port: 0,
            sni: sni ?? "",
            publicKey: [UInt8](publicKey),
            shortId: shortId.map { [UInt8]($0) } ?? [],
            alpn: Self.normalizeALPN(alpn)
        )
        client.profile = .chrome133
        self.impl = client
        super.init()
        client.queue.async { client.startWithConnectedFD(connectedFD) }
    }

    // 4. ShadowTLS v1/v2/v3
    public init(
        host: String,
        port: UInt16,
        sni: String?,
        shadowPassword: String,
        alpn: [String]?,
        skipVerify: Bool
    ) {
        let client = RTLSClient(
            host: host,
            port: port,
            sni: sni ?? "",
            publicKey: [],
            shortId: [],
            alpn: Self.normalizeALPN(alpn),
            plainMode: true,
            plainPassword: shadowPassword,
            plainSkipVerify: skipVerify
        )
        self.impl = client
        super.init()
        client.queue.async { client.start() }
    }

    // 5. 通用 Chrome 指纹 TLS 1.3 客户端
    public convenience init(
        host: String,
        port: UInt16,
        sni: String?,
        alpn: [String]?,
        skipVerify: Bool
    ) {
        self.init(
            host: host,
            port: port,
            sni: sni,
            alpn: alpn,
            skipVerify: skipVerify,
            profile: "chrome"
        )
    }

    // 6. 通用浏览器指纹（chrome / chrome-133 / firefox-120 / firefox-148 / safari-16 / safari-26）
    public init(
        host: String,
        port: UInt16,
        sni: String?,
        alpn: [String]?,
        skipVerify: Bool,
        profile: String
    ) {
        let client = RTLSClient(
            host: host,
            port: port,
            sni: sni ?? "",
            publicKey: [],
            shortId: [],
            alpn: Self.normalizeALPN(alpn),
            plainMode: true,
            plainPassword: "",
            plainSkipVerify: skipVerify
        )
        self.impl = client
        super.init()
        guard let parsed = RTLHelloProfile.fromProfileName(profile) else {
            client.queue.async {
                client.fail(.config, "不支持的浏览器指纹 profile: \(profile)")
            }
            return
        }
        client.profile = parsed
        client.queue.async { client.start() }
    }

    // 7. Restls 客户端（3 个协议回调）
    public init(
        host: String,
        port: UInt16,
        sni: String?,
        alpn: [String]?,
        skipVerify: Bool,
        restlsSessionId: @escaping (Data, Data) -> Data,
        restlsFirstRecordMask: @escaping (Data) -> Data,
        restlsClientFinished: @escaping (Data) -> Void
    ) {
        let client = RTLSClient(
            host: host,
            port: port,
            sni: sni ?? "",
            publicKey: [],
            shortId: [],
            alpn: Self.normalizeALPN(alpn),
            plainMode: true,
            plainPassword: "",
            plainSkipVerify: skipVerify
        )
        client.restlsMode = true
        client.restlsSessionIdProvider = restlsSessionId
        client.restlsFirstRecordMaskProvider = restlsFirstRecordMask
        client.restlsClientFinishedObserver = restlsClientFinished
        self.impl = client
        super.init()
        client.queue.async { client.start() }
    }

    // 8. JLS 客户端（2 个协议回调）
    public init(
        host: String,
        port: UInt16,
        sni: String?,
        alpn: [String]?,
        jlsClientHelloRandom: @escaping (Data) -> Data?,
        jlsServerHelloAuthenticator: @escaping (Data) -> Bool
    ) {
        let client = RTLSClient(
            host: host,
            port: port,
            sni: sni ?? "",
            publicKey: [],
            shortId: [],
            alpn: Self.normalizeALPN(alpn),
            plainMode: true,
            plainPassword: "",
            plainSkipVerify: false
        )
        client.jlsMode = true
        client.jlsClientHelloRandomProvider = jlsClientHelloRandom
        client.jlsServerHelloAuthenticator = jlsServerHelloAuthenticator
        self.impl = client
        super.init()
        client.queue.async { client.start() }
    }

    deinit {
        let client = impl
        client.queue.async { client.cancel() }
    }

    // MARK: - Properties

    public var serverRandom: Data? {
        syncOnQueue {
            impl.serverRandom.isEmpty ? nil : Data(impl.serverRandom)
        }
    }

    public var plainHandshakeReceivedBytes: Data? {
        syncOnQueue {
            impl.plainHandshakeReceived.isEmpty ? nil : Data(impl.plainHandshakeReceived)
        }
    }

    public var shadowHandshakeHMACInput: Data? {
        syncOnQueue {
            impl.shadowHMACInput.isEmpty ? nil : Data(impl.shadowHMACInput)
        }
    }

    public var ready: Bool {
        syncOnQueue { impl.ready }
    }

    public var negotiatedALPN: String {
        syncOnQueue { impl.negotiatedALPN }
    }

    public var failureHandler: ((Error) -> Void)? {
        get {
            syncOnQueue { impl.failureHandler }
        }
        set {
            let client = impl
            let box = RTLUncheckedBox(value: newValue)
            client.queue.async { client.failureHandler = box.value }
        }
    }

    // MARK: - Methods

    public func decryptServerAppRecord(_ record: Data, innerType: UnsafeMutablePointer<UInt8>?) -> Data? {
        let result: (plain: Data, innerType: UInt8)? = syncOnQueue {
            impl.decryptServerAppRecord(record)
        }
        if let result {
            innerType?.pointee = result.innerType
            return result.plain
        }
        return nil
    }

    public func sendBytes(_ data: Data, completion: @escaping RTLCompletion) {
        let bytes = [UInt8](data)
        let client = impl
        let box = RTLUncheckedBox(value: completion)
        client.queue.async {
            client.enqueueSend(bytes, completion: box.value)
        }
    }

    public func receiveMaximumLength(_ length: UInt, completion: @escaping RTLReadCompletion) {
        let client = impl
        let box = RTLUncheckedBox(value: completion)
        client.queue.async {
            client.enqueueReceive(maximumLength: length, completion: box.value)
        }
    }

    public func whenReady(_ completion: @escaping RTLCompletion) {
        let client = impl
        let box = RTLUncheckedBox(value: completion)
        client.queue.async {
            client.enqueueWhenReady(box.value)
        }
    }

    public func finishSend() {
        let client = impl
        client.queue.async {
            client.requestFinishSend()
        }
    }

    public func cancel() {
        let client = impl
        client.queue.async {
            client.cancel()
        }
    }

    public func switchToRawReadAndTakeLeftover() -> Data {
        syncOnQueue { impl.switchToRawReadAndTakeLeftover() }
    }

    public func switchToRawWrite() {
        syncOnQueue { impl.rawWrite = true }
    }

    // MARK: - Queue Helper

    private func syncOnQueue<T>(_ body: () -> T) -> T {
        if impl.onQueue() {
            return body()
        }
        return impl.queue.sync(execute: body)
    }
}
