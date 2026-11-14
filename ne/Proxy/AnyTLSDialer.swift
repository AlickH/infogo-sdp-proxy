import CryptoKit
import Foundation
import Network

/// AnyTLS 客户端（单流版本）。
///
/// 线上格式（从 anytls-go 的协议行为整理，实现是本仓库自己写的）：
///
///     TLS 建连
///     32 字节 SHA256(password) + u16 填充长度 + 零填充     ← 认证
///     [cmd=4 设置][cmd=1 SYN sid=1][cmd=2 PSH sid=1 目标地址]
///     之后每段数据是 cmd=2 PSH 帧，帧头 7 字节：cmd(1) sid(4) len(2)
///     对端 cmd=3 FIN 表示流结束，cmd=7 SYNACK 带 payload 表示建流失败
///
/// 会话复用（一条 TLS 里跑多条流）没做：每条连接单独建一条 TLS。协议兼容，
/// 只是少了握手复用带来的延迟收益，见 docs/NATIVE-PROXY.md 的备注。
final class AnyTLSDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["anytls"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let config: [String: String]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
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

        let tls = ProxyTLS.from(config: config, server: server)
        ProxyTransport.connect(server: server, port: port, tls: tls, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                let session = AnyTLSSession(conn: conn, password: self.password,
                                            target: addr, queue: queue)
                session.start { err in
                    if let err { completion(.failure(err)) }
                    else { completion(.success(session)) }
                }
            }
        }
    }
}

/// 一条 TLS 上的单个 AnyTLS 流。
final class AnyTLSSession: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    private let queue: DispatchQueue
    private let streamID: UInt32 = 1
    private var padding: AnyTLSPadding

    private var inbound = Data()
    /// 收尾标记：eof=对端 FIN；failure=协议/连接错误
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0

    /// 帧读取循环正在跑，避免并发 receive
    private var reading = false
    private var closed = false
    private var started = false

    /// 攒到这么多就不再从 socket 读帧，等消费者取走（背压）
    private static let highWatermark = 256 * 1024

    var onFailure: ((Error) -> Void)?

    init(conn: NWConnection, password: String, target: [UInt8], queue: DispatchQueue) {
        self.conn = conn
        self.queue = queue
        self.padding = AnyTLSPadding()
        self.target = target
        self.passwordDigest = Self.sha256(Data(password.utf8))
    }

    private let target: [UInt8]
    private let passwordDigest: Data

    // MARK: - 建流

    func start(completion: @escaping @Sendable (Error?) -> Void) {
        guard !started else { return }
        started = true

        var initial = Data(passwordDigest)
        let plen = UInt16(padding.authPaddingLength)
        initial.append(UInt8(plen >> 8))       // 网络序，不能直接写内存字节
        initial.append(UInt8(plen & 0xff))
        initial.append(Data(repeating: 0, count: Int(plen)))

        // 设置帧：告诉服务器版本与填充规则（md5 不匹配时服务器会下发新规则）
        let settings = "v=2\nclient=SDP\npadding-md5=\(padding.md5)"
        var frames = Data()
        frames.append(Self.frame(cmd: 4, sid: 0, payload: Data(settings.utf8)))
        frames.append(Self.frame(cmd: 1, sid: streamID, payload: Data()))
        frames.append(Self.frame(cmd: 2, sid: streamID, payload: Data(target)))
        initial.append(padding.shape(frames))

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

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        if let failure { completion(failure); return }
        if closed || eof { completion(DialerError.transport("流已关闭")); return }
        var batch = Data()
        var rest = data
        while !rest.isEmpty {
            let n = min(rest.count, 32 * 1024)
            batch.append(Self.frame(cmd: 2, sid: streamID, payload: Data(rest.prefix(n))))
            rest.removeFirst(n)
        }
        if batch.isEmpty { completion(nil); return }
        let shaped = padding.shape(batch)
        conn.send(content: shaped, completion: .contentProcessed { err in
            completion(err.map { DialerError.transport("anytls 发送失败：\($0)") })
        })
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if !inbound.isEmpty {
            let n = min(inbound.count, maximumLength)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            completion(chunk, false, nil)
            maybeRead()
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        maybeRead()
    }

    func finishSend() {
        guard !closed else { return }
        _ = sendControl(cmd: 3, payload: Data())
    }

    func cancel() {
        closed = true
        conn.cancel()
    }

    // MARK: - 收帧

    private func maybeRead() {
        guard !reading, !closed, failure == nil, !eof else { return }
        // 没人在等且缓冲已满：先不读，形成背压
        if pendingReceive == nil && inbound.count >= Self.highWatermark { return }
        readFrame()
    }

    private func readFrame() {
        guard !reading, !closed, failure == nil, !eof else { return }
        reading = true
        readExactly(7) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                if self.eof { self.reading = false } else { self.fail(e) }
            case .success(let header):
                let cmd = header[header.startIndex]
                let sid = UInt32(header[header.startIndex + 1]) << 24
                    | UInt32(header[header.startIndex + 2]) << 16
                    | UInt32(header[header.startIndex + 3]) << 8
                    | UInt32(header[header.startIndex + 4])
                let length = Int(header[header.startIndex + 5]) << 8
                    | Int(header[header.startIndex + 6])
                self.readExactly(length) { result in
                    switch result {
                    case .failure(let e):
                        if self.eof { self.reading = false } else { self.fail(e) }
                    case .success(let payload):
                        self.reading = false
                        self.handle(cmd: cmd, sid: sid, payload: payload)
                        self.maybeRead()
                    }
                }
            }
        }
    }

    private func handle(cmd: UInt8, sid: UInt32, payload: Data) {
        switch cmd {
        case 0:     // waste：填充，丢弃
            break
        case 2:     // PSH：流数据
            guard sid == streamID else { break }
            if !payload.isEmpty {
                inbound.append(payload)
                deliver()
            }
        case 3:     // FIN：对端关闭写侧
            guard sid == streamID else { break }
            eof = true
            deliver()
        case 4:     // settings（服务器不会发，防御性忽略）
            break
        case 5:     // alert：服务器报错
            let text = String(data: payload, encoding: .utf8) ?? ""
            fail(DialerError.rejected("anytls 服务器：\(text)"))
        case 6:     // 服务器下发新的填充规则
            if let raw = String(data: payload, encoding: .utf8) {
                padding.update(scheme: raw)
            }
        case 7:     // SYNACK：payload 非空表示建流失败
            if !payload.isEmpty {
                let text = String(data: payload, encoding: .utf8) ?? ""
                fail(DialerError.rejected("anytls 建流失败：\(text)"))
            }
        case 8:     // 心跳请求：回一个响应，否则对端可能判定超时
            _ = sendControl(cmd: 9, payload: Data())
        case 9:
            break
        case 10:    // 服务器设置：目前不依赖其中的版本号
            break
        default:
            break
        }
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

    private func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        pending?(nil, false, error)
        onFailure?(error)
    }

    private func sendControl(cmd: UInt8, payload: Data) -> Bool {
        guard !closed else { return false }
        var data = Self.frame(cmd: cmd, sid: streamID, payload: payload)
        if cmd != 3 { data = padding.shape(data) }
        conn.send(content: data, completion: .contentProcessed { _ in })
        return true
    }

    // MARK: - 读取辅助

    private func readExactly(_ n: Int,
                             completion: @escaping @Sendable (Result<Data, Error>) -> Void) {
        if n == 0 { completion(.success(Data())); return }
        var buffer = Data()
        func step() {
            let want = n - buffer.count
            conn.receive(minimumIncompleteLength: want, maximumLength: want) {
                [weak self] data, _, isDone, err in
                guard let self else { return }
                if let err {
                    completion(.failure(DialerError.transport("\(err)")))
                    return
                }
                if let data, !data.isEmpty {
                    buffer.append(data)
                    if buffer.count >= n {
                        completion(.success(buffer))
                    } else {
                        step()
                    }
                } else if isDone {
                    completion(.failure(DialerError.transport("anytls 连接已关闭")))
                } else {
                    self.queue.async { step() }
                }
            }
        }
        step()
    }

    private static func frame(cmd: UInt8, sid: UInt32, payload: Data) -> Data {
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

    private static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }
}
