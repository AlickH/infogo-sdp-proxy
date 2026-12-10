import Foundation

/// ShadowQuic 原生客户端（SwiftQUIC + JLS）。
///
/// 协议（spongebob888/shadowquic，与 mihomo transport/shadowquic 一致）：
/// 一条 QUIC 连接上开若干双向流，每条流首字节是命令（0x01 = TCP connect），
/// 后面跟 SOCKS5 地址；认证完全由 JLS 在 TLS ClientHello/ServerHello 的
/// random 字段里完成（见 QUICJLSHandshake.swift），不校验伪装证书链。
///
/// 一条连接可以并发开流；握手完成前的 open 请求排队，握手失败时统一回调错误。
final class ShadowQUICConnection: @unchecked Sendable {
    private let connection: SwiftQUICConnection
    private let queue: DispatchQueue
    private let lock = NSLock()
    /// 握手结束（成功/失败/关闭）时广播，供 DATAGRAM 上限查询等待协商完成。
    private let handshakeCondition = NSCondition()
    private var handshakeSettled = false
    private var ready = false
    private var failure: Error?
    private var closed = false
    private struct PendingOpen {
        /// nil 表示单向流（UDP 数据流），非 nil 表示带请求头的双向流。
        let request: Data?
        /// true 表示必须等 1-RTT 握手完成才能开流。DATAGRAM 只能在
        /// 1-RTT 之后发送，所以 UDP 关联（控制流/单向流）都走这条路径。
        var requiresFullHandshake = false
        let completion: (SwiftQUICStream?, Error?) -> Void
    }
    private var pending: [PendingOpen] = []
    private var peerStreamHandler: ((SwiftQUICStream) -> Void)?
    /// 连接失败/空闲关闭时通知上层拨号器及时释放引用。
    var onInvalidated: (@Sendable () -> Void)?
    /// 已有可用于 0-RTT 的缓存会话：握手完成前也立即开流，数据走 early data。
    private let earlyDataEligible: Bool
    private let upBps: UInt64
    private let downBps: UInt64

    // MARK: DATAGRAM

    /// QUIC DATAGRAM 端点。一条连接只有一个端点：ShadowQuic 在 DATAGRAM
    /// payload 前加 u16 id 区分目标，这里按 id 分发给注册过的关联。
    private var datagramEndpoint: SwiftQUICDatagramTransport?
    /// id → 关联的接收回调。id 由服务端在控制流上分配，客户端按控制流映射。
    private var datagramRoutes: [UInt16: (Data?) -> Void] = [:]
    /// 控制流映射读到之前就到达的数据报（服务端先写映射再发 DATAGRAM，
    /// 但两条路径不保证有序），每个 id 最多缓存 32 个，超出丢弃并计数。
    private var datagramPending: [UInt16: [Data]] = [:]
    private var datagramUnknownID = 0
    private var datagramClosed = false

    /// 对端 DATAGRAM 载荷上限（含 ShadowQuic 自己的 u16 id 头）。
    /// 0 表示对端没有启用 DATAGRAM（transport parameter 缺失）。
    var datagramPayloadLimit: Int {
        connection.datagramPayloadLimit
    }

    /// 控制流映射读到之前到达的数据报缓存上限（与 mihomo connState 一致）。
    private static let maxPendingDatagramsPerID = 32

    init(host: String, port: UInt16, sni: String?, alpn: String?,
         username: String, password: String,
         upBps: UInt64 = 0, downBps: UInt64 = 0,
         congestionControl: QUICCongestionControlKind = .bbr,
         sessionCache: QUICSessionCache? = nil,
         enableEarlyData: Bool = false,
         maxDatagramFrameSize: UInt64 = 1400,
         interfaceName: String = "", ipVersion: String = "dual",
         jlsCipherSuites: [UInt16] = [0x1301],
         jlsKeyShareGroups: [UInt16] = [0x001d]) {
        let protocols = (alpn ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let serverName = Self.serverName(sni: sni, host: host)
        let usernameValue = username
        let passwordValue = password
        let serverALPN = protocols.isEmpty ? ["h3"] : protocols

        var configuration = SwiftQUICConnection.Configuration(alpn: serverALPN)
        configuration.serverName = serverName
        configuration.interfaceName = interfaceName
        configuration.ipVersion = ipVersion
        configuration.handshakeTimeout = 15
        configuration.idleTimeout = 60
        configuration.initialMaxData = 64 * 1024 * 1024
        configuration.initialMaxStreamData = 16 * 1024 * 1024
        // 1400 = QUIC 包长上限（加上 IP/UDP 头仍在 1500 MTU 内），与
        // mihomo/hysteria2 的 QUIC 数据报尺寸一致：DATAGRAM 模式下单个 UDP
        // 载荷（含 u16 id）必须放进一个 QUIC 包，1200B 的 UDP 报文才有空间。
        configuration.maxDatagramSize = 1400
        // 本端接收上限写进 transport parameter；mihomo outbound 同名选项
        // 默认也是 1400（服务端据此决定回包 DATAGRAM 帧的上限）。
        self.upBps = upBps
        self.downBps = downBps
        configuration.maxDatagramFrameSize = maxDatagramFrameSize
        if congestionControl == .brutal {
            if upBps > 0 {
                configuration.congestionControl = .brutal
                // 配置用字节/秒，SwiftQUIC 内部用 bit/s。
                configuration.brutalTXRate = upBps * 8
                configuration.brutalRXRate = downBps * 8
            } else {
                configuration.congestionControl = .bbr
            }
        } else {
            configuration.congestionControl = congestionControl
        }
        if enableEarlyData, let sessionCache {
            configuration.sessionCache = sessionCache
            configuration.enableEarlyData = true
        }
        configuration.handshakeProvider = { parameters in
            try QUICJLSHandshakeProvider(parameters: parameters,
                                         username: usernameValue,
                                         password: passwordValue,
                                         cipherSuites: jlsCipherSuites,
                                         keyShareGroups: jlsKeyShareGroups)
        }

        // 缓存键必须与 SwiftQUICConnection.prepareSessionResumption 完全一致。
        earlyDataEligible = enableEarlyData && sessionCache?.entry(
            host: host, port: port, alpn: serverALPN.first ?? "",
            serverName: serverName) != nil

        connection = SwiftQUICConnection(host: host, port: port,
                                         configuration: configuration)
        queue = connection.queue
        connection.onPeerStream = { [weak self] stream in
            guard let self else {
                stream.cancel()
                return
            }
            self.lock.lock()
            let handler = self.peerStreamHandler
            self.lock.unlock()
            if let handler {
                handler(stream)
            } else {
                stream.cancel()
            }
        }
        connection.onStateChange = { [weak self] state in
            if case .closed = state { self?.markClosed() }
        }
        // DATAGRAM 端点在连接建立前就可以挂上（只登记状态，不发包）；
        // 先挂接收循环，服务端 ID 映射到达前收到的小概率数据报会被缓存。
        datagramEndpoint = connection.openDatagramTransport()
        pumpDatagrams()
        connection.start { [weak self] result in
            guard let self else { return }
            switch result {
            case .success:
                self.lock.lock()
                self.ready = true
                let requests = self.pending
                self.pending.removeAll()
                self.lock.unlock()
                self.settleHandshake()
                if self.upBps > 0 || self.downBps > 0 {
                    self.negotiateBrutalExtension()
                }
                for request in requests { self.start(request) }
            case .failure(let error):
                self.fail(error)
            }
        }
    }

    /// ShadowQUIC Brutal 0xff 扩展协商（对齐 mihomo transport/shadowquic/extension_brutal.go）：
    /// 发送 [0xff][0x6d69686f6d6f0001][v1=1][flags=0][len=8][receiveBPS BE]，
    /// 读回 [v1][flags][len][serverRx BE]；对端不支持时静默降级不拆主连接。
    private func negotiateBrutalExtension() {
        let stream = connection.openStream()
        var req = Data()
        req.append(0xff)
        let extID: UInt64 = 0x6d69686f6d6f0001
        var extBE = extID.bigEndian
        withUnsafeBytes(of: &extBE) { req.append(contentsOf: $0) }
        req.append(0x01) // version 1
        req.append(0x00) // flags
        req.append(contentsOf: [0x00, 0x08]) // length = 8
        var rxBE = downBps.bigEndian
        withUnsafeBytes(of: &rxBE) { req.append(contentsOf: $0) }
        stream.send(req) { [weak self] err in
            guard let self, err == nil else {
                stream.cancel()
                return
            }
            stream.finishSend()
            self.readBrutalResponse(stream: stream, buffer: Data())
        }
    }

    private func readBrutalResponse(stream: SwiftQUICStream, buffer: Data) {
        var acc = buffer
        stream.receive(maximumLength: 64) { [weak self] data, eof, error in
            guard let self else { stream.cancel(); return }
            if let data, !data.isEmpty { acc.append(data) }
            if acc.count >= 4 {
                let version = acc[0]
                let flags = acc[1]
                let payloadLen = Int(acc[2]) << 8 | Int(acc[3])
                if version != 1 || payloadLen > 64 {
                    stream.cancel()
                    return
                }
                if acc.count >= 4 + payloadLen {
                    stream.cancel()
                    let rxAuto = (flags & 1) != 0
                    var serverRx: UInt64 = 0
                    if payloadLen >= 8 {
                        for i in 0..<8 {
                            serverRx = (serverRx << 8) | UInt64(acc[4 + i])
                        }
                    }
                    if rxAuto || self.upBps == 0 {
                        self.connection.switchCongestionControl(to: .bbr)
                    } else {
                        let actualTx = serverRx > 0 ? min(self.upBps, serverRx) : self.upBps
                        self.connection.switchCongestionControl(to: .brutal,
                                                                brutalTXBitsPerSecond: actualTx * 8)
                    }
                    return
                }
            }
            if eof || error != nil {
                stream.cancel()
                return
            }
            self.readBrutalResponse(stream: stream, buffer: acc)
        }
    }

    /// 打开一条到 host:port 的双向流，并写入 command=0x01 + SOCKS5 地址。
    /// completion 在连接队列上执行，完成表示请求已进入发送缓冲。
    func openStream(toHost host: String, port: UInt16,
                    completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            completion(nil, DialerError.badConfig("目标地址过长"))
            return
        }
        var request = Data([0x01])
        request.append(contentsOf: address)
        enqueue(request: request, completion: completion)
    }

    /// 打开 UDP ASSOCIATE 控制流：
    ///   - udp-over-stream=false（mihomo 默认）：command=0x03 CommandAssociateDatagram，
    ///     数据走 QUIC DATAGRAM（载荷前 u16 id）；
    ///   - udp-over-stream=true：command=0x04 CommandAssociateStream，数据走单向流。
    /// 两者后面都跟 SOCKS5 地址 0.0.0.0:0（上游 UnspecifiedAddr）。
    /// 必须等 1-RTT 握手完成：DATAGRAM 不能随 0-RTT 发送。
    func openUDPAssociation(overStream: Bool,
                            completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        let command: UInt8 = overStream ? 0x04 : 0x03
        let request = Data([command, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        enqueue(PendingOpen(request: request, requiresFullHandshake: true,
                            completion: completion))
    }

    /// 打开一条客户端→服务端的单向流，用于 UDP 数据（首 2 字节是目标 id）。
    func openUniStream(completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        enqueue(PendingOpen(request: nil, completion: completion))
    }

    // MARK: DATAGRAM 收发

    /// 发送一个已编码的数据报（u16 id + payload）。DATAGRAM 不可靠：
    /// completion 只表示已交给 QUIC 层，不表示对端收到；超过协商上限由
    /// SwiftQUIC 明确报错（不做截断/分片）。
    func sendDatagram(_ payload: Data, completion: @escaping (Error?) -> Void) {
        guard let endpoint = datagramEndpoint else {
            completion(DialerError.transport("shadowquic DATAGRAM 端点未初始化"))
            return
        }
        endpoint.send(payload, completion: completion)
    }

    /// 注册服务端分配的数据报 id；回调在主线程之外由连接队列调用，
    /// `nil` 表示连接已关闭。注册前到达的数据报会按序补投。
    func registerDatagramRoute(id: UInt16, handler: @escaping (Data?) -> Void) {
        lock.lock()
        if datagramClosed {
            lock.unlock()
            handler(nil)
            return
        }
        datagramRoutes[id] = handler
        let pending = datagramPending.removeValue(forKey: id) ?? []
        lock.unlock()
        for payload in pending { handler(payload) }
    }

    func unregisterDatagramRoute(id: UInt16) {
        lock.lock()
        datagramRoutes.removeValue(forKey: id)
        datagramPending.removeValue(forKey: id)
        lock.unlock()
    }

    /// 自检/诊断：收到的、无法匹配任何关联的数据报数量。
    var unknownDatagramCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return datagramUnknownID
    }

    /// 唯一的接收循环：一次只有一个在途 receive，拿到数据报后按 u16 id
    /// 分发并继续排下一个。
    private func pumpDatagrams() {
        datagramEndpoint?.receive { [weak self] data, error in
            guard let self else { return }
            if let error = error {
                self.failDatagramRoutes(error)
                return
            }
            if let data {
                self.dispatchDatagram(data)
            }
            self.pumpDatagrams()
        }
    }

    private func dispatchDatagram(_ data: Data) {
        guard data.count >= 2 else {
            lock.lock()
            datagramUnknownID += 1
            lock.unlock()
            return
        }
        let bytes = [UInt8](data.prefix(2))
        let id = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
        let payload = Data(data.dropFirst(2))
        lock.lock()
        let handler = datagramRoutes[id]
        if handler == nil {
            // 控制流映射尚未读到：缓存有限个，超出丢弃（DATAGRAM 本就允许丢）。
            var queue = datagramPending[id] ?? []
            let totalPending = datagramPending.values.reduce(0) { $0 + $1.count }
            if queue.count < Self.maxPendingDatagramsPerID && totalPending < 1024 {
                queue.append(payload)
                datagramPending[id] = queue
            } else {
                datagramUnknownID += 1
            }
        }
        lock.unlock()
        handler?(payload)
    }

    private func failDatagramRoutes(_ error: Error) {
        lock.lock()
        if datagramClosed {
            lock.unlock()
            return
        }
        datagramClosed = true
        let handlers = Array(datagramRoutes.values)
        datagramRoutes.removeAll()
        datagramPending.removeAll()
        lock.unlock()
        // 只在使用过 DATAGRAM 时才记日志，避免纯 TCP 连接关闭时刷噪音。
        if !handlers.isEmpty {
            SDPDialerLog.log("shadowquic DATAGRAM 接收停止: \(error.localizedDescription)")
        }
        for handler in handlers { handler(nil) }
    }

    /// 服务端发起的单向流（每条 UDP 目标一条）。回调在连接队列上执行。
    func setUniStreamHandler(_ handler: ((SwiftQUICStream) -> Void)?) {
        lock.lock()
        peerStreamHandler = handler
        lock.unlock()
    }

    /// 空闲 keep-alive 间隔（毫秒）；0 关闭。
    func setKeepAliveInterval(_ milliseconds: UInt64) {
        connection.setKeepAliveInterval(Double(milliseconds) / 1000)
    }

    /// 自检/诊断用：QUIC 连接统计（cc、pacing_rate、0-RTT 计数等）。
    func statisticsSnapshot() -> QUICStats {
        connection.statistics()
    }

    /// 是否还能开新流（握手完成、连接未失效）。
    var usable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return ready && !closed && failure == nil
    }

    /// 等握手结束（成功、失败或关闭）。DATAGRAM 上限依赖对端 transport
    /// parameter，握手完成前读到的是 0，不能用来判定「不支持 DATAGRAM」。
    func waitForHandshake(timeout: TimeInterval = 20) -> Error? {
        let deadline = Date().addingTimeInterval(timeout)
        handshakeCondition.lock()
        while !handshakeSettled {
            if !handshakeCondition.wait(until: deadline) { break }
        }
        let settled = handshakeSettled
        handshakeCondition.unlock()
        guard settled else {
            return DialerError.transport("shadowquic 握手超时")
        }
        lock.lock()
        defer { lock.unlock() }
        if let failure { return failure }
        if closed { return DialerError.transport("shadowquic 连接已关闭") }
        if !ready { return DialerError.transport("shadowquic 握手未完成") }
        return nil
    }

    private func settleHandshake() {
        handshakeCondition.lock()
        handshakeSettled = true
        handshakeCondition.broadcast()
        handshakeCondition.unlock()
    }

    /// 是否还能复用（握手进行中也算）：避免并发拨号重复建连。
    var reusable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !closed && failure == nil
    }

    /// 彻底关闭连接，所有在途流收到错误。
    func cancel() {
        connection.close()
        markClosed()
    }

    // MARK: - 内部

    private static func serverName(sni: String?, host: String) -> String? {
        let name = (sni ?? "").trimmingCharacters(in: .whitespaces)
        let candidate = name.isEmpty ? host : name
        guard !candidate.isEmpty, !isIPLiteral(candidate) else { return nil }
        return candidate
    }

    private static func isIPLiteral(_ text: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return true }
        var v6 = in6_addr()
        return inet_pton(AF_INET6, text, &v6) == 1
    }

    private func enqueue(request: Data,
                        completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        enqueue(PendingOpen(request: request, completion: completion))
    }

    private func enqueue(_ open: PendingOpen) {
        queue.async { [weak self] in
            guard let self else {
                open.completion(nil, DialerError.transport("shadowquic 连接已释放"))
                return
            }
            self.lock.lock()
            if let failure = self.failure {
                self.lock.unlock()
                open.completion(nil, failure)
                return
            }
            let canStartEarly = self.earlyDataEligible
                && !open.requiresFullHandshake
            if self.ready || canStartEarly {
                // 有缓存会话时不排队：立即开流，请求头与数据在 0-RTT
                // 密钥就绪后就能发出；服务端拒绝时 SwiftQUIC 会按 1-RTT 重发。
                // UDP 关联（requiresFullHandshake）例外：DATAGRAM 只能 1-RTT。
                self.lock.unlock()
                self.start(open)
            } else {
                self.pending.append(open)
                self.lock.unlock()
            }
        }
    }

    /// 握手已完成：开流并（双向流）写入请求头。
    private func start(_ open: PendingOpen) {
        guard let request = open.request else {
            open.completion(connection.openUnidirectionalStream(), nil)
            return
        }
        let stream = connection.openStream()
        write(request: request, on: stream, completion: open.completion)
    }

    private func write(request: Data, on stream: SwiftQUICStream,
                       completion: @escaping (SwiftQUICStream?, Error?) -> Void) {
        stream.send(request) { error in
            if let error {
                stream.cancel()
                completion(nil, error)
            } else {
                completion(stream, nil)
            }
        }
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failure == nil { failure = error }
        let requests = pending
        pending.removeAll()
        let invalidated = onInvalidated
        onInvalidated = nil
        lock.unlock()
        settleHandshake()
        failDatagramRoutes(error)
        for request in requests { request.completion(nil, error) }
        invalidated?()
    }

    private func markClosed() {
        lock.lock()
        closed = true
        let requests = pending
        pending.removeAll()
        let invalidated = onInvalidated
        onInvalidated = nil
        lock.unlock()
        let error = failure ?? DialerError.transport("shadowquic 连接已关闭")
        settleHandshake()
        failDatagramRoutes(error)
        for request in requests { request.completion(nil, error) }
        invalidated?()
    }
}
