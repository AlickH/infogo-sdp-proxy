import CryptoKit
import Foundation
import Network

/// AnyTLS 客户端。
///
/// 线上格式（从 anytls-go 的协议行为整理，实现是本仓库自己写的）：
///
///     TLS 建连
///     32 字节 SHA256(password) + u16 填充长度 + 零填充     ← 认证（每会话一次）
///     [cmd=4 设置]                                         ← 每会话一次
///     之后每开一条连接：[cmd=1 SYN sid] [cmd=2 PSH sid 目标地址]
///     数据：cmd=2 PSH 帧，帧头 7 字节：cmd(1) sid(4) len(2)
///     对端 cmd=3 FIN 表示流结束，cmd=7 SYNACK 带 payload 表示建流失败
///
/// 一个 TLS 会话可以承载多条流（sid 从 1 递增）；空闲会话会被复用，省掉
/// 每条连接的 TLS 握手。会话上限 8 条并发流，超过就再开一个 TLS 会话。
final class AnyTLSDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["anytls"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let config: [String: String]
    /// 在 init 里建好：lazy 初始化在多线程同时 connect 时不是线程安全的
    private let client: AnyTLSClient

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        let server = config["server"] ?? ""
        let port = UInt16(config["port"] ?? "") ?? 0
        let password = config["password"] ?? ""
        self.server = server
        self.port = port
        self.password = password
        self.client = AnyTLSClient(server: server, port: port,
                                   password: password, config: config)
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("anytls 需要 server 与 port")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("anytls 需要 password")))
            return
        }
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        client.openStream(target: addr, queue: queue, completion: completion)
    }
}

/// 一个节点上的会话池：优先复用已有会话，没有可用的才新建 TLS。
final class AnyTLSClient: @unchecked Sendable {
    private let server: String
    private let port: UInt16
    private let passwordDigest: Data
    private let tls: ProxyTLS
    private let lock = NSLock()
    private var sessions: [AnyTLSMultiplexSession] = []
    private var sweepTimer: DispatchSourceTimer?

    init(server: String, port: UInt16, password: String, config: [String: String]) {
        self.server = server
        self.port = port
        self.passwordDigest = Data(SHA256.hash(data: Data(password.utf8)))
        self.tls = ProxyTLS.from(config: config, server: server)
        // 空闲会话回收：否则每次并发高峰都会永久留下几条 TLS 连接
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "anytls-idle"))
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in self?.sweepIdleSessions() }
        timer.resume()
        sweepTimer = timer
    }

    func openStream(target: [UInt8], queue: DispatchQueue,
                    completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let session = reusableSession() {
            session.openStream(target: target, completion: completion)
            return
        }
        ProxyTransport.connect(server: server, port: port, tls: tls, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                let session = AnyTLSMultiplexSession(
                    conn: conn, passwordDigest: self.passwordDigest, queue: queue,
                    onClosed: { [weak self] closed in self?.remove(closed) })
                session.start { err in
                    if let err {
                        completion(.failure(err))
                        return
                    }
                    self.lock.lock()
                    self.sessions.append(session)
                    self.lock.unlock()
                    session.openStream(target: target, completion: completion)
                }
            }
        }
    }

    private func reusableSession() -> AnyTLSMultiplexSession? {
        lock.lock()
        defer { lock.unlock() }
        sessions.removeAll { !$0.alive }
        return sessions.first { $0.canAcceptStream }
    }

    private func remove(_ session: AnyTLSMultiplexSession) {
        lock.lock()
        sessions.removeAll { $0 === session }
        lock.unlock()
    }

    private func sweepIdleSessions() {
        lock.lock()
        let idle = sessions.filter { $0.shouldCloseIdle }
        lock.unlock()
        for session in idle { session.closeIdle() }
    }
}

/// 一条 TLS 连接：承载多条流。
final class AnyTLSMultiplexSession: @unchecked Sendable {
    private let conn: NWConnection
    private let queue: DispatchQueue
    private let passwordDigest: Data
    private let onClosed: (AnyTLSMultiplexSession) -> Void
    private var padding = AnyTLSPadding()

    private let stateLock = NSLock()
    private var _alive = true
    private var _streamCount = 0

    private var nextStreamID: UInt32 = 0
    private var streams: [UInt32: AnyTLSMuxStream] = [:]
    private var reading = false
    private var started = false
    private var lastActiveAt = DispatchTime.now().uptimeNanoseconds

    private static let maxStreams = 8
    private static let streamHighWatermark = 256 * 1024

    var alive: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return _alive
    }

    var canAcceptStream: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return _alive && _streamCount < Self.maxStreams
    }

    /// 没有活跃流且超过 60 秒没动过。
    var shouldCloseIdle: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        guard _alive, _streamCount == 0 else { return false }
        let idle = Double(DispatchTime.now().uptimeNanoseconds - lastActiveAt) / 1e9
        return idle > 60
    }

    func closeIdle() {
        queue.async { self.failAll(DialerError.transport("anytls 空闲会话关闭")) }
    }

    init(conn: NWConnection, passwordDigest: Data, queue: DispatchQueue,
         onClosed: @escaping (AnyTLSMultiplexSession) -> Void) {
        self.conn = conn
        self.passwordDigest = passwordDigest
        self.queue = queue
        self.onClosed = onClosed
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let e):
                self?.failAll(DialerError.transport("\(e)"))
            case .cancelled:
                self?.failAll(DialerError.transport("连接被取消"))
            default:
                break
            }
        }
    }

    // MARK: - 会话建立

    func start(completion: @escaping @Sendable (Error?) -> Void) {
        guard !started else { return }
        started = true
        var initial = Data(passwordDigest)
        let plen = UInt16(padding.authPaddingLength)
        initial.append(UInt8(plen >> 8))
        initial.append(UInt8(plen & 0xff))
        initial.append(Data(repeating: 0, count: Int(plen)))
        let settings = "v=2\nclient=SDP\npadding-md5=\(padding.md5)"
        initial.append(padding.shape(Self.frame(cmd: 4, sid: 0,
                                                payload: Data(settings.utf8))))
        conn.send(content: initial, completion: .contentProcessed { [weak self] err in
            guard let self else { return }
            if let err {
                completion(DialerError.transport("anytls 认证包发送失败：\(err)"))
                return
            }
            completion(nil)
            self.queue.async { self.readFrame() }
        })
    }

    // MARK: - 流

    func openStream(target: [UInt8],
                    completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        queue.async {
            guard self.alive else {
                completion(.failure(DialerError.transport("anytls 会话已关闭")))
                return
            }
            self.nextStreamID += 1
            let sid = self.nextStreamID
            let stream = AnyTLSMuxStream(session: self, sid: sid)
            self.streams[sid] = stream
            self.stateLock.lock()
            self._streamCount += 1
            self.lastActiveAt = DispatchTime.now().uptimeNanoseconds
            self.stateLock.unlock()

            var batch = Data()
            batch.append(Self.frame(cmd: 1, sid: sid, payload: Data()))
            batch.append(Self.frame(cmd: 2, sid: sid, payload: Data(target)))
            self.conn.send(content: self.padding.shape(batch),
                           completion: .contentProcessed { err in
                guard let err else {
                    completion(.success(stream))
                    return
                }
                self.removeStream(sid)
                completion(.failure(DialerError.transport("anytls 建流失败：\(err)")))
            })
        }
    }

    fileprivate func sendData(_ sid: UInt32, data: Data,
                              completion: @escaping (Error?) -> Void) {
        guard alive, streams[sid] != nil else {
            completion(DialerError.transport("anytls 流已关闭"))
            return
        }
        var batch = Data()
        var rest = data
        while !rest.isEmpty {
            let n = min(rest.count, 32 * 1024)
            batch.append(Self.frame(cmd: 2, sid: sid, payload: Data(rest.prefix(n))))
            rest.removeFirst(n)
        }
        guard !batch.isEmpty else { completion(nil); return }
        conn.send(content: padding.shape(batch), completion: .contentProcessed { err in
            completion(err.map { DialerError.transport("anytls 发送失败：\($0)") })
        })
    }

    fileprivate func finishStream(_ sid: UInt32) {
        guard alive, streams[sid] != nil else { return }
        let frame = padding.shape(Self.frame(cmd: 3, sid: sid, payload: Data()))
        conn.send(content: frame, completion: .contentProcessed { _ in })
        removeStream(sid)
    }

    fileprivate func cancelStream(_ sid: UInt32) {
        finishStream(sid)
    }

    /// 流不再使用：从表里摘掉；会话本身继续留着复用。
    private func removeStream(_ sid: UInt32) {
        guard streams.removeValue(forKey: sid) != nil else { return }
        stateLock.lock()
        _streamCount = max(0, _streamCount - 1)
        lastActiveAt = DispatchTime.now().uptimeNanoseconds
        stateLock.unlock()
    }

    // MARK: - 收帧

    private func readFrame() {
        guard alive else { return }
        reading = true
        StreamRead.exactly(conn, 7, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                self.reading = false
                self.failAll(e)
            case .success(.none):
                self.reading = false
                self.failAll(DialerError.transport("anytls 连接已关闭"))
            case .success(.some(let header)):
                let cmd = header[header.startIndex]
                let sid = UInt32(header[header.startIndex + 1]) << 24
                    | UInt32(header[header.startIndex + 2]) << 16
                    | UInt32(header[header.startIndex + 3]) << 8
                    | UInt32(header[header.startIndex + 4])
                let length = Int(header[header.startIndex + 5]) << 8
                    | Int(header[header.startIndex + 6])
                StreamRead.exactly(self.conn, length, queue: self.queue) { payloadResult in
                    switch payloadResult {
                    case .failure(let e):
                        self.reading = false
                        self.failAll(e)
                    case .success(.none):
                        self.reading = false
                        self.failAll(DialerError.transport("anytls 帧被截断"))
                    case .success(.some(let payload)):
                        self.reading = false
                        self.handle(cmd: cmd, sid: sid, payload: payload)
                        self.queue.async { self.readFrame() }
                    }
                }
            }
        }
    }

    private func handle(cmd: UInt8, sid: UInt32, payload: Data) {
        switch cmd {
        case 0:     // waste
            break
        case 2:     // PSH
            streams[sid]?.append(payload)
        case 3:     // FIN
            streams[sid]?.remoteFIN()
        case 4:
            break
        case 5:     // alert：整条会话失效
            let text = String(data: payload, encoding: .utf8) ?? ""
            failAll(DialerError.rejected("anytls 服务器：\(text)"))
        case 6:     // 服务器下发新的填充规则
            if let raw = String(data: payload, encoding: .utf8) {
                padding.update(scheme: raw)
            }
        case 7:     // SYNACK：payload 非空表示建流失败
            if !payload.isEmpty, let stream = streams[sid] {
                let text = String(data: payload, encoding: .utf8) ?? ""
                stream.fail(DialerError.rejected("anytls 建流失败：\(text)"))
            }
        case 8:     // 心跳
            let frame = padding.shape(Self.frame(cmd: 9, sid: 0, payload: Data()))
            conn.send(content: frame, completion: .contentProcessed { _ in })
        default:
            break
        }
    }

    private func failAll(_ error: Error) {
        stateLock.lock()
        guard _alive else {
            stateLock.unlock()
            return
        }
        _alive = false
        stateLock.unlock()
        onClosed(self)
        let all = streams
        streams.removeAll()
        stateLock.lock()
        _streamCount = 0
        stateLock.unlock()
        for (_, stream) in all { stream.fail(error) }
        conn.cancel()
    }

    fileprivate static func frame(cmd: UInt8, sid: UInt32, payload: Data) -> Data {
        var out = Data(capacity: 7 + payload.count)
        out.append(cmd)
        out.append(UInt8((sid >> 24) & 0xff))
        out.append(UInt8((sid >> 16) & 0xff))
        out.append(UInt8((sid >> 8) & 0xff))
        out.append(UInt8(sid & 0xff))
        let len = UInt16(payload.count)
        out.append(UInt8((len >> 8) & 0xff))
        out.append(UInt8(len & 0xff))
        out.append(payload)
        return out
    }
}

/// 会话里的一条流，对转发层暴露 ProxyStream。
final class AnyTLSMuxStream: ProxyStream, @unchecked Sendable {
    private weak var session: AnyTLSMultiplexSession?
    private let sid: UInt32

    private var inbound = Data()
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var closed = false

    var onFailure: ((Error) -> Void)?

    init(session: AnyTLSMultiplexSession, sid: UInt32) {
        self.session = session
        self.sid = sid
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        if let failure { completion(failure); return }
        if closed || eof { completion(DialerError.transport("流已关闭")); return }
        session?.sendData(sid, data: data, completion: completion)
            ?? completion(DialerError.transport("anytls 会话已关闭"))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if !inbound.isEmpty {
            let n = min(inbound.count, maximumLength)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            completion(chunk, false, nil)
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
    }

    func finishSend() {
        guard !closed else { return }
        closed = true
        session?.finishStream(sid)
    }

    func cancel() {
        guard !closed else { return }
        closed = true
        session?.cancelStream(sid)
    }

    fileprivate func append(_ data: Data) {
        guard !closed, failure == nil else { return }
        inbound.append(data)
        deliver()
    }

    fileprivate func remoteFIN() {
        eof = true
        deliver()
    }

    fileprivate func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inbound.isEmpty {
            let n = min(inbound.count, max(1, pendingMaximum))
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }
}
