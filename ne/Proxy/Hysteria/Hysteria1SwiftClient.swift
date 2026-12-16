import Foundation

/// Hysteria v1 原生客户端（SwiftQUIC 版）。
///
/// 协议事实以 apernet/hysteria app/v1.3.5 的 `core/cs` 为准：
///
///   1. QUIC/TLS1.3，ALPN 默认 `hysteria`（配置可覆盖）。
///   2. 控制流（客户端开的第一条双向流）：
///        u8 version=3 | u64 sendBPS | u64 recvBPS | u16 authLen | auth
///      ← u8 ok | u64 sendBPS | u64 recvBPS | u16 msgLen | msg
///      ok=0 表示认证失败，msg 是服务端给出的原因。
///   3. TCP：每条连接一条双向流，首次写入
///        u8 UDP=0 | u16 hostLen | host | u16 port
///      服务端回
///        u8 ok | u32 udpSessionID | u16 msgLen | msg
///      之后是裸字节。`fast-open` 时请求写完就返回，首个 receive 才等响应。
///   4. UDP：开一条双向流写 `u8 UDP=1`（其余字段为空）拿 sessionID；载荷走
///      QUIC DATAGRAM，udpMessage =
///        u32 sessionID | u16 hostLen | host | u16 port | u16 msgID |
///        u8 fragID | u8 fragCount | u16 dataLen | data
///      超过 1200 字节按 msgID 分片。
///   5. obfs（XPlus / wechat）作用在包连接层，QUIC 层无感知：直接复用
///      `HysteriaObfs.mm` 的 HQObfsCodec（与 hysteria2 的 salamander/gecko
///      共用同一份实现）。
///   6. 端口跳跃：官方 v1 只换本地 UDP socket + 服务端端口，不通知 QUIC 层
///      （apernet/quic-go fork 在服务端 SetRemoteAddr）。这里用
///      `SwiftQUICConnection.switchUDPPath` 做同样的事：同一连接、同一
///      packet number 空间，旧 socket 保留一个跳跃周期接收迟到包。
///
/// 线程：内部串行队列；对外回调在该队列上执行，拨号器再切回引擎队列。
/// `receive()` 是阻塞调用，不能从内部回调里调用。
final class Hysteria1SwiftClient: @unchecked Sendable {
    private let server: String
    private let port: UInt16
    private let sni: String
    private let insecure: Bool
    private let auth: Data
    private let upBps: UInt64
    private let downBps: UInt64
    private let alpn: [String]
    private let fastOpen: Bool
    private let obfsType: String
    private let obfsPassword: String
    private let hopPorts: [UInt16]
    private let hopSeconds: Double
    private let fingerprint: String
    private let interfaceName: String
    private let ipVersion: String

    private let queue: DispatchQueue = {
        let queue = DispatchQueue(label: "com.alick.flame.hysteria1.swift")
        queue.setSpecific(key: Hysteria1SwiftClient.queueKey, value: 1)
        return queue
    }()
    private static let queueKey = DispatchSpecificKey<UInt8>()
    private let stateLock = NSLock()
    private var stateUsable = true
    private var stateDatagramEnabled = false

    private var connection: SwiftQUICConnection?
    private var datagrams: SwiftQUICDatagramTransport?
    private var controlStream: SwiftQUICStream?
    private var controlTimer: DispatchSourceTimer?
    private var started = false
    private var ready = false
    private var failure: Error?
    private var cancelled = false
    private var currentPort: UInt16
    private var hopping = false
    private var hopTimer: DispatchSourceTimer?
    /// 连接失败/空闲关闭时通知上层拨号器及时释放引用。
    var onInvalidated: (@Sendable () -> Void)?

    private var pendingStreams: [(host: String, port: UInt16,
                                  completion: (Hysteria1SwiftStreamHandle?, Error?) -> Void)] = []
    private var pendingUDP: [(Hysteria1SwiftUDPSession?, Error?) -> Void] = []
    private var sessions: [UInt32: Hysteria1SwiftUDPSession] = [:]
    /// 已交给上层、尚未取消的 TCP 流；有打开的空闲流时不能把连接关闭误判成无活跃工作。
    private var activeStreamHandles: Set<ObjectIdentifier> = []

    init(server: String, port: UInt16, sni: String, insecure: Bool, auth: Data,
         upBps: UInt64, downBps: UInt64, alpn: [String], fastOpen: Bool,
         obfsType: String, obfsPassword: String,
         ports: [UInt16], hopSeconds: Double,
         fingerprint: String = "", interfaceName: String = "", ipVersion: String = "dual") {
        self.server = server
        self.port = port
        self.sni = sni
        self.insecure = insecure
        self.auth = auth
        self.upBps = upBps
        self.downBps = downBps
        self.alpn = alpn
        self.fastOpen = fastOpen
        self.obfsType = obfsType
        self.obfsPassword = obfsPassword
        self.hopPorts = ports
        self.hopSeconds = hopSeconds
        self.fingerprint = fingerprint
        self.interfaceName = interfaceName
        self.ipVersion = ipVersion
        // 官方 v1 的 addrIndex 随机：初始连接就落在 ports 列表里的随机一个。
        self.currentPort = ports.randomElement() ?? port
    }

    // MARK: - 公共接口

    var usable: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return stateUsable
    }

    func openStream(toHost host: String, port targetPort: UInt16,
                    completion: @escaping (Hysteria1SwiftStreamHandle?, Error?) -> Void) {
        queue.async {
            self.startIfNeeded()
            if let failure = self.failure {
                completion(nil, failure)
                return
            }
            if self.ready {
                self.openStreamNow(host: host, port: targetPort, completion: completion)
            } else {
                self.pendingStreams.append((host, targetPort, completion))
            }
        }
    }

    func createUDPSession(completion: @escaping (Hysteria1SwiftUDPSession?, Error?) -> Void) {
        queue.async {
            self.startIfNeeded()
            if let failure = self.failure {
                completion(nil, failure)
                return
            }
            if self.ready {
                self.createUDPSessionNow(completion)
            } else {
                self.pendingUDP.append(completion)
            }
        }
    }

    func cancel() {
        queue.async { self.shutdown() }
    }

    // MARK: - 连接与控制流

    private func startIfNeeded() {
        if started || cancelled { return }
        started = true
        var config = SwiftQUICConnection.Configuration(
            alpn: alpn.isEmpty ? ["hysteria"] : alpn)
        config.serverName = sni.isEmpty ? nil : sni
        config.insecure = insecure
        config.pinnedCertificateSHA256 = fingerprint.isEmpty ? nil : fingerprint
        config.interfaceName = interfaceName
        config.ipVersion = ipVersion
        config.initialMaxData = 64 * 1024 * 1024
        config.initialMaxStreamData = 16 * 1024 * 1024
        config.maxDatagramSize = 1400
        config.idleTimeout = 30
        config.keepAliveInterval = 10
        // 与 Hysteria2 及 UDPFlow 的 443 端口 120s 空闲上限对齐（默认配置）：
        // v1 的 UDP 会话同样走 DATAGRAM 并受 UDPFlow 计时，60s 时连接会先
        // 被 QUIC 空闲回收，会话仍在 120s 窗口内即断。
        config.keepAliveMaxIdle = 120
        // v1 的速率协商：客户端把 up/down 写进 clientHello，服务端在
        // serverHello 里回它接受的上限。Brutal 的发送速率在连接建立前
        // 就要确定，这里先按本端 up 配，服务端若压得更低会在日志里体现。
        config.congestionControl = .brutal
        config.brutalTXRate = max(1, upBps) * 8
        config.brutalRXRate = max(1, downBps) * 8
        if !obfsType.isEmpty {
            // 复用 HysteriaObfs.mm 里与官方服务端互通过的 XPlus/wechat 实现。
            guard let codec = HQObfsCodec(type: obfsType, password: obfsPassword,
                                          minPacket: 0, maxPacket: 0) else {
                fail(DialerError.badConfig("hysteria v1 不支持的 obfs=\(obfsType)"))
                return
            }
            config.packetTransform = Hysteria1PacketTransform(codec: codec)
        }
        if let qlog = ProcessInfo.processInfo.environment["FLAME_SWIFT_QUIC_QLOG"],
           !qlog.isEmpty {
            config.qlogPath = qlog
        }
        let connection = SwiftQUICConnection(host: server, port: currentPort,
                                             configuration: config, queue: queue)
        self.connection = connection
        connection.onStateChange = { [weak self] state in
            guard let self else { return }
            if case .closed = state {
                self.queue.async {
                    guard !self.cancelled, self.failure == nil else { return }
                    let closeReason = self.connection?.closeReason
                    let reason = closeReason.map { "\($0)" } ?? "QUIC 连接已关闭"
                    self.fail(DialerError.transport(reason),
                              isNormalClose: (closeReason as? QUICError)?.isGracefulClose == true)
                }
            }
        }
        Hysteria1SwiftLog.log("连接 \(server):\(currentPort) alpn=\(config.alpn)")
        connection.start { [weak self] result in
            guard let self else { return }
            switch result {
            case .success:
                self.beginControlStream()
            case .failure(let error):
                self.fail(DialerError.transport("QUIC 握手失败：\(error)"))
            }
        }
    }

    private func beginControlStream() {
        guard let connection else {
            fail(DialerError.transport("QUIC 连接已释放"))
            return
        }
        guard auth.count <= Int(UInt16.max) else {
            fail(DialerError.badConfig("hysteria v1 auth 超过 65535 字节"))
            return
        }
        datagrams = connection.openDatagramTransport()
        startDatagramLoop()
        stateLock.lock()
        stateDatagramEnabled = (datagrams?.maxDatagramSize ?? 0) > 0
        stateLock.unlock()

        let stream = connection.openStream()
        controlStream = stream
        var hello = Data([3])
        hello.append(contentsOf: Hysteria1SwiftClient.uint64Bytes(upBps))
        hello.append(contentsOf: Hysteria1SwiftClient.uint64Bytes(downBps))
        hello.append(contentsOf: Hysteria1SwiftClient.uint16Bytes(UInt16(auth.count)))
        hello.append(auth)
        stream.send(hello) { error in
            if let error {
                self.fail(DialerError.transport("Hysteria v1 控制流写入失败：\(error)"))
            }
        }
        startControlTimer()
        readControlResponse(Data())
    }

    private func startControlTimer() {
        controlTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 10)
        timer.setEventHandler { [weak self] in
            self?.fail(DialerError.transport("Hysteria v1 控制流超时"))
        }
        timer.resume()
        controlTimer = timer
    }

    private func readControlResponse(_ buffer: Data) {
        guard let controlStream else { return }
        var buffer = buffer
        controlStream.receive(maximumLength: 4096) { data, eof, error in
            self.queue.async {
                if let error {
                    self.fail(DialerError.transport("Hysteria v1 控制流读取失败：\(error)"))
                    return
                }
                if let data { buffer.append(data) }
                if self.parseControlResponse(buffer) { return }
                if eof {
                    self.fail(DialerError.transport("Hysteria v1 控制流在认证完成前结束"))
                    return
                }
                self.readControlResponse(buffer)
            }
        }
    }

    /// 返回 true 表示响应已完整处理（成功或失败都会终结控制流）。
    private func parseControlResponse(_ buffer: Data) -> Bool {
        guard buffer.count >= 19 else { return false }
        let ok = buffer[buffer.startIndex] != 0
        let serverSend = Hysteria1SwiftClient.readU64(buffer, 1)
        let serverRecv = Hysteria1SwiftClient.readU64(buffer, 9)
        let messageLength = Int(Hysteria1SwiftClient.readU16(buffer, 17) ?? 0)
        guard buffer.count >= 19 + messageLength else { return false }
        let start = buffer.startIndex + 19
        let message = String(data: buffer[start..<start + messageLength],
                             encoding: .utf8) ?? ""
        controlTimer?.cancel()
        controlTimer = nil
        guard ok else {
            fail(DialerError.rejected("Hysteria v1 认证失败：\(message)"))
            return true
        }
        // 服务端回的 RecvBPS 是它愿意接收的上限（min(本端 up, 服务端 recv)），
        // 官方客户端用它设置 Brutal 发送速率。
        let negotiatedUp = min(upBps, serverRecv)
        if negotiatedUp > 0 {
            connection?.updateBrutalTXRate(bitsPerSecond: negotiatedUp * 8)
        }
        Hysteria1SwiftLog.log("认证通过 server_tx=\(serverSend)B/s "
                              + "server_rx=\(serverRecv)B/s up=\(upBps)B/s "
                              + "down=\(downBps)B/s negotiated_up=\(negotiatedUp)B/s")
        ready = true
        startHopTimer()
        let streams = pendingStreams
        pendingStreams.removeAll()
        for item in streams {
            openStreamNow(host: item.host, port: item.port, completion: item.completion)
        }
        let udpRequests = pendingUDP
        pendingUDP.removeAll()
        for completion in udpRequests { createUDPSessionNow(completion) }
        return true
    }

    // MARK: - TCP

    private func openStreamNow(host: String, port targetPort: UInt16,
                               completion: @escaping (Hysteria1SwiftStreamHandle?, Error?) -> Void) {
        guard let connection else {
            completion(nil, DialerError.transport("QUIC 连接已释放"))
            return
        }
        guard let hostBytes = host.data(using: .utf8), hostBytes.count <= Int(UInt16.max) else {
            completion(nil, DialerError.badConfig("目标地址无法编码"))
            return
        }
        let raw = connection.openStream()
        let handle = Hysteria1SwiftStreamHandle(raw: raw, queue: queue)
        let handleID = ObjectIdentifier(handle)
        activeStreamHandles.insert(handleID)
        handle.onCancel = { [weak self] in
            self?.queue.async { self?.activeStreamHandles.remove(handleID) }
        }
        handle.begin(host: hostBytes, port: targetPort, fastOpen: fastOpen) { [weak self] stream, error in
            if stream == nil {
                self?.activeStreamHandles.remove(handleID)
            }
            completion(stream, error)
        }
    }

    // MARK: - UDP

    private func createUDPSessionNow(_ completion: @escaping (Hysteria1SwiftUDPSession?, Error?) -> Void) {
        stateLock.lock()
        let datagramEnabled = stateDatagramEnabled
        stateLock.unlock()
        guard datagramEnabled else {
            completion(nil, DialerError.rejected("服务端未启用 QUIC DATAGRAM"))
            return
        }
        guard let connection else {
            completion(nil, DialerError.transport("QUIC 连接已释放"))
            return
        }
        let stream = connection.openStream()
        // clientRequest{UDP: true}：Host 为空、Port 为 0。
        stream.send(Data([1, 0, 0, 0, 0])) { error in
            if let error {
                stream.cancel()
                self.queue.async {
                    completion(nil, DialerError.transport(
                        "Hysteria v1 UDP 关联请求失败：\(error)"))
                }
                return
            }
            self.readUDPAssociate(stream, buffer: Data(), completion: completion)
        }
    }

    private func readUDPAssociate(_ stream: SwiftQUICStream, buffer: Data,
                                  completion: @escaping (Hysteria1SwiftUDPSession?, Error?) -> Void) {
        var buffer = buffer
        stream.receive(maximumLength: 4096) { data, eof, error in
            self.queue.async {
                if let error {
                    stream.cancel()
                    completion(nil, DialerError.transport(
                        "Hysteria v1 UDP 关联响应失败：\(error)"))
                    return
                }
                if let data { buffer.append(data) }
                if let response = Hysteria1SwiftClient.parseServerResponse(buffer) {
                    guard response.ok else {
                        stream.cancel()
                        completion(nil, DialerError.rejected(
                            "Hysteria v1 UDP 被拒绝：\(response.message)"))
                        return
                    }
                    let session = Hysteria1SwiftUDPSession(
                        client: self, sessionID: response.sessionID,
                        associateStream: stream)
                    self.sessions[response.sessionID] = session
                    Hysteria1SwiftLog.log("UDP 会话 sessionID=\(response.sessionID)")
                    completion(session, nil)
                    return
                }
                if eof {
                    stream.cancel()
                    completion(nil, DialerError.transport(
                        "Hysteria v1 UDP 关联响应在完成前结束"))
                    return
                }
                self.readUDPAssociate(stream, buffer: buffer, completion: completion)
            }
        }
    }

    private func startDatagramLoop() {
        guard let datagrams else { return }
        datagrams.receive { [weak self] data, error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    // 与 fail() 的 hadActiveWork 口径一致：无活跃工作时才降级。
                    if (error as? QUICError)?.isGracefulClose == true, self.sessions.isEmpty,
                       self.activeStreamHandles.isEmpty, self.pendingStreams.isEmpty,
                       self.pendingUDP.isEmpty {
                        Hysteria1SwiftLog.log(.verbose, "DATAGRAM 连接正常关闭：\(error)")
                    } else {
                        Hysteria1SwiftLog.log("DATAGRAM 接收结束 \(error)")
                    }
                    return
                }
                if let data { self.handleDatagram(data) }
                self.startDatagramLoop()
            }
        }
    }

    private func handleDatagram(_ data: Data) {
        guard data.count >= 14 else { return }
        guard let sessionID = Hysteria1SwiftClient.readU32(data, 0),
              let hostLength = Hysteria1SwiftClient.readU16(data, 4) else { return }
        let base = data.startIndex
        var offset = 6
        guard data.count >= offset + Int(hostLength) + 8 else { return }
        let hostStart = base + offset
        let hostEnd = hostStart + Int(hostLength)
        let host = String(decoding: data[hostStart..<hostEnd], as: UTF8.self)
        offset += Int(hostLength)
        guard let port = Hysteria1SwiftClient.readU16(data, offset),
              let messageID = Hysteria1SwiftClient.readU16(data, offset + 2),
              let dataLength = Hysteria1SwiftClient.readU16(data, offset + 6) else {
            return
        }
        let fragID = data[base + offset + 4]
        let fragCount = data[base + offset + 5]
        offset += 8
        guard data.count >= offset + Int(dataLength) else { return }
        guard let session = sessions[sessionID] else { return }
        let payload = Data(data[(base + offset)..<(base + offset + Int(dataLength))])
        session.deliver(messageID: messageID, fragID: fragID, fragCount: fragCount,
                        address: Hysteria1SwiftClient.address(host, port),
                        payload: payload)
    }

    fileprivate func sendUDP(_ payload: Data, host: String, port: UInt16,
                             sessionID: UInt32,
                             completion: @escaping (Error?) -> Void) {
        queue.async {
            guard let datagrams = self.datagrams else {
                completion(DialerError.transport("QUIC DATAGRAM 未就绪"))
                return
            }
            let limit = min(1200, datagrams.maxDatagramSize)
            guard limit > 0 else {
                completion(DialerError.transport("服务端未启用 QUIC DATAGRAM"))
                return
            }
            let hostUTF8 = host.utf8
            let hostCount = hostUTF8.count
            guard hostCount <= Int(UInt16.max) else {
                completion(DialerError.badConfig("UDP 目标地址无法编码"))
                return
            }
            // 4 + 2 + host + 2 + 2 + 1 + 1 + 2
            let headerSize = 14 + hostCount
            guard headerSize + 1 <= limit else {
                completion(DialerError.badConfig("UDP 目标地址过长"))
                return
            }
            let maxPayload = limit - headerSize
            let fragments = max(1, (payload.count + maxPayload - 1) / maxPayload)
            guard fragments <= 255 else {
                completion(DialerError.transport("UDP 载荷过大"))
                return
            }
            let messageID = UInt16.random(in: 1...UInt16.max)

            @inline(__always)
            func buildFragment(index: Int, start: Int, end: Int) -> Data {
                let chunkLen = end - start
                var message = Data(capacity: headerSize + chunkLen)
                var prefixHdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                    UInt8((sessionID >> 24) & 0xff),
                    UInt8((sessionID >> 16) & 0xff),
                    UInt8((sessionID >> 8) & 0xff),
                    UInt8(sessionID & 0xff),
                    UInt8((hostCount >> 8) & 0xff),
                    UInt8(hostCount & 0xff)
                )
                withUnsafeBytes(of: &prefixHdr) { message.append(contentsOf: $0) }
                message.append(contentsOf: hostUTF8)
                var tailHdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                    UInt8((port >> 8) & 0xff),
                    UInt8(port & 0xff),
                    UInt8((messageID >> 8) & 0xff),
                    UInt8(messageID & 0xff),
                    UInt8(index),
                    UInt8(fragments),
                    UInt8((chunkLen >> 8) & 0xff),
                    UInt8(chunkLen & 0xff)
                )
                withUnsafeBytes(of: &tailHdr) { message.append(contentsOf: $0) }
                if chunkLen > 0 {
                    let s = payload.startIndex + start
                    message.append(payload[s..<(s + chunkLen)])
                }
                return message
            }

            if fragments == 1 {
                let message = buildFragment(index: 0, start: 0, end: payload.count)
                datagrams.send(message, completion: completion)
                return
            }

            let errorLock = NSLock()
            var firstError: Error?
            let group = DispatchGroup()
            for index in 0..<fragments {
                let start = index * maxPayload
                let end = min(payload.count, start + maxPayload)
                let message = buildFragment(index: index, start: start, end: end)
                group.enter()
                datagrams.send(message) { error in
                    if let error {
                        errorLock.lock()
                        if firstError == nil { firstError = error }
                        errorLock.unlock()
                    }
                    group.leave()
                }
            }
            group.notify(queue: self.queue) {
                errorLock.lock()
                let error = firstError
                errorLock.unlock()
                completion(error)
            }
        }
    }

    fileprivate func removeSession(_ id: UInt32) {
        queue.async { self.sessions.removeValue(forKey: id) }
    }

    // MARK: - 端口跳跃

    private func startHopTimer() {
        guard hopPorts.count > 1, hopSeconds > 0 else { return }
        hopTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + hopSeconds, repeating: hopSeconds)
        timer.setEventHandler { [weak self] in self?.performHop() }
        timer.resume()
        hopTimer = timer
        Hysteria1SwiftLog.log("端口跳跃已启动 \(hopPorts.count) 个端口 "
                              + "间隔 \(hopSeconds)s 起始 \(currentPort)")
    }

    private func performHop() {
        guard let connection, ready, !hopping else { return }
        let candidates = hopPorts.filter { $0 != currentPort }
        guard let target = candidates.randomElement() ?? hopPorts.randomElement() else {
            return
        }
        hopping = true
        // 旧 socket 保留一个跳跃周期：服务端认识到新地址前还会往旧端口发包。
        connection.switchUDPPath(port: target, keepPreviousFor: hopSeconds) { result in
            self.queue.async {
                self.hopping = false
                switch result {
                case .success:
                    self.currentPort = target
                    Hysteria1SwiftLog.log("端口跳跃成功 \(target)")
                case .failure(let error):
                    Hysteria1SwiftLog.log("端口跳跃失败 \(target)：\(error)")
                }
            }
        }
    }

    // MARK: - 失败 / 关闭

    private func fail(_ error: Error, isNormalClose: Bool = false) {
        if DispatchQueue.getSpecific(key: Hysteria1SwiftClient.queueKey) == nil {
            queue.async { self.fail(error, isNormalClose: isNormalClose) }
            return
        }
        let wasReady = ready
        let hadActiveWork = !pendingStreams.isEmpty || !pendingUDP.isEmpty
            || !sessions.isEmpty || !activeStreamHandles.isEmpty
        if failure == nil { failure = error }
        stateLock.lock()
        stateUsable = false
        stateDatagramEnabled = false
        stateLock.unlock()
        ready = false
        controlTimer?.cancel()
        controlTimer = nil
        hopTimer?.cancel()
        hopTimer = nil
        let streams = pendingStreams
        pendingStreams.removeAll()
        for item in streams { item.completion(nil, error) }
        let udpRequests = pendingUDP
        pendingUDP.removeAll()
        for completion in udpRequests { completion(nil, error) }
        for session in sessions.values { session.closeFromClient() }
        sessions.removeAll()
        activeStreamHandles.removeAll()
        let conn = connection
        connection = nil
        datagrams = nil
        controlStream = nil
        let invalidated = onInvalidated
        onInvalidated = nil
        conn?.close()
        if isNormalClose && wasReady && !hadActiveWork {
            Hysteria1SwiftLog.log(.verbose, "连接正常关闭：\(error)")
        } else {
            Hysteria1SwiftLog.log("失败 \(error)")
        }
        invalidated?()
    }

    private func shutdown() {
        guard !cancelled else { return }
        cancelled = true
        stateLock.lock()
        stateUsable = false
        stateDatagramEnabled = false
        stateLock.unlock()
        controlTimer?.cancel()
        controlTimer = nil
        hopTimer?.cancel()
        hopTimer = nil
        for session in sessions.values { session.closeFromClient() }
        sessions.removeAll()
        activeStreamHandles.removeAll()
        let error = DialerError.transport("Hysteria v1 客户端已关闭")
        let streams = pendingStreams
        pendingStreams.removeAll()
        for item in streams { item.completion(nil, error) }
        let udpRequests = pendingUDP
        pendingUDP.removeAll()
        for completion in udpRequests { completion(nil, error) }
        let conn = connection
        connection = nil
        datagrams = nil
        controlStream = nil
        onInvalidated = nil
        conn?.close()
    }

    // MARK: - 小工具

    static func address(_ host: String, _ port: UInt16) -> String {
        let formatted = host.contains(":") ? "[\(host)]" : host
        return "\(formatted):\(port)"
    }

    private static func parseServerResponse(
        _ buffer: Data
    ) -> (ok: Bool, sessionID: UInt32, message: String)? {
        guard buffer.count >= 7 else { return nil }
        let ok = buffer[buffer.startIndex] != 0
        guard let sessionID = readU32(buffer, 1) else { return nil }
        let messageLength = Int(readU16(buffer, 5) ?? 0)
        guard buffer.count >= 7 + messageLength else { return nil }
        let start = buffer.startIndex + 7
        let message = String(data: buffer[start..<start + messageLength],
                             encoding: .utf8) ?? ""
        return (ok, sessionID, message)
    }

    private static func uint16Bytes(_ value: UInt16) -> [UInt8] {
        [UInt8(value >> 8), UInt8(value & 0xff)]
    }

    private static func uint64Bytes(_ value: UInt64) -> [UInt8] {
        (0..<8).map { UInt8((value >> UInt64(56 - $0 * 8)) & 0xff) }
    }

    static func appendU16(_ value: UInt16, to data: inout Data) {
        data.append(UInt8(value >> 8))
        data.append(UInt8(value & 0xff))
    }

    static func appendU32(_ value: UInt32, to data: inout Data) {
        data.append(UInt8(value >> 24))
        data.append(UInt8((value >> 16) & 0xff))
        data.append(UInt8((value >> 8) & 0xff))
        data.append(UInt8(value & 0xff))
    }

    fileprivate static func readU16(_ data: Data, _ offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= data.count else { return nil }
        let start = data.startIndex + offset
        return UInt16(data[start]) << 8 | UInt16(data[start + 1])
    }

    private static func readU32(_ data: Data, _ offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= data.count else { return nil }
        let start = data.startIndex + offset
        return UInt32(data[start]) << 24 | UInt32(data[start + 1]) << 16
            | UInt32(data[start + 2]) << 8 | UInt32(data[start + 3])
    }

    private static func readU64(_ data: Data, _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 {
            value = value << 8 | UInt64(data[data.startIndex + offset + index])
        }
        return value
    }
}

enum Hysteria1SwiftLog {
    static func log(_ message: String) { Diag.log("hysteria", "v1: \(message)") }

    static func log(_ level: Diag.Level, _ message: String) {
        Diag.log(level, "hysteria", "v1: \(message)")
    }
}

/// Hysteria v1 的包连接层混淆（XPlus / wechat），直接复用 C++ 实现。
final class Hysteria1PacketTransform: QUICPacketTransform, @unchecked Sendable {
    private let codec: HQObfsCodec

    init(codec: HQObfsCodec) { self.codec = codec }

    func encode(_ packet: Data) -> [Data] {
        codec.wrapOutgoing(packet)
    }

    func decode(_ packet: Data) -> Data? {
        codec.unwrapIncoming(packet)
    }
}

/// 一条 Hysteria v1 TCP 流：先写 clientRequest、读 serverResponse，之后是裸字节。
final class Hysteria1SwiftStreamHandle: @unchecked Sendable {
    private let raw: SwiftQUICStream
    private let queue: DispatchQueue
    private var openCompletion: ((Hysteria1SwiftStreamHandle?, Error?) -> Void)?
    private var responseBuffer = Data()
    private var pendingPayload = Data()
    private var pendingPayloadOffset = 0
    private var responseParsed = false
    private var opened = false
    private var failed = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingReceiveMax = 0

    var failureHandler: ((Error) -> Void)?
    /// 上层取消这条流时通知客户端；失败路径由 relay 关闭后调用 `cancel()` 统一收尾，
    /// 这样连接线程关闭全部流时不会抢在客户端判定活跃工作之前扣减计数。
    var onCancel: (() -> Void)?

    init(raw: SwiftQUICStream, queue: DispatchQueue) {
        self.raw = raw
        self.queue = queue
        raw.onFailure = { [weak self] error in
            guard let self else { return }
            self.queue.async { self.fail(error) }
        }
    }

    deinit {
        // 上层直接释放未 cancel 的流时靠 deinit 回收登记；正常路径的
        // cancel/onCancel 先行时这里只是重复移除。
        onCancel?()
    }

    func begin(host: Data, port: UInt16, fastOpen: Bool,
               completion: @escaping (Hysteria1SwiftStreamHandle?, Error?) -> Void) {
        openCompletion = completion
        var request = Data([0])
        Hysteria1SwiftClient.appendU16(UInt16(host.count), to: &request)
        request.append(host)
        Hysteria1SwiftClient.appendU16(port, to: &request)
        raw.send(request) { error in
            if let error {
                self.queue.async {
                    self.fail(DialerError.transport("clientRequest 发送失败：\(error)"))
                }
                return
            }
            if fastOpen {
                // 官方 v1：请求写完就返回，serverResponse 留到首个 Read。
                self.queue.async {
                    guard !self.failed else { return }
                    self.opened = true
                    let completion = self.openCompletion
                    self.openCompletion = nil
                    completion?(self, nil)
                }
            }
            self.readResponse()
        }
    }

    private func readResponse() {
        raw.receive(maximumLength: 4096) { data, eof, error in
            self.queue.async {
                if let error {
                    self.fail(DialerError.transport("serverResponse 读取失败：\(error)"))
                    return
                }
                if let data { self.responseBuffer.append(data) }
                if self.parseResponse() { return }
                if eof {
                    self.fail(DialerError.transport("serverResponse 在完成之前结束"))
                } else {
                    self.readResponse()
                }
            }
        }
    }

    /// 返回 true 表示响应已完整解析（成功或失败都会走 openCompletion）。
    private func parseResponse() -> Bool {
        guard responseBuffer.count >= 7 else { return false }
        let status = responseBuffer[responseBuffer.startIndex]
        let messageLength = Int(Hysteria1SwiftClient.readU16(responseBuffer, 5) ?? 0)
        guard responseBuffer.count >= 7 + messageLength else { return false }
        let start = responseBuffer.startIndex + 7
        let message = String(data: responseBuffer[start..<start + messageLength],
                             encoding: .utf8) ?? ""
        let payloadStart = responseBuffer.startIndex + 7 + messageLength
        if payloadStart < responseBuffer.endIndex {
            pendingPayload = Data(responseBuffer[payloadStart..<responseBuffer.endIndex])
            pendingPayloadOffset = 0
        } else {
            pendingPayload = Data()
            pendingPayloadOffset = 0
        }
        responseBuffer = Data()
        responseParsed = true
        guard status != 0 else {
            fail(DialerError.rejected(
                "服务端拒绝：\(message.isEmpty ? "no message" : message)"))
            return true
        }
        if !opened {
            opened = true
            let completion = openCompletion
            openCompletion = nil
            completion?(self, nil)
        }
        if let pending = pendingReceive {
            pendingReceive = nil
            deliverPending(maximumLength: pendingReceiveMax, completion: pending)
        }
        return true
    }

    private func deliverPending(maximumLength: Int,
                                completion: @escaping (Data?, Bool, Error?) -> Void) {
        let avail = pendingPayload.count - pendingPayloadOffset
        guard avail > 0 else {
            // fast-open 下 ServerResponse 单独到达时绝不回调 (nil, false, nil)（遵循 C-1），
            // 继续向底层流读取真实数据。
            raw.receive(maximumLength: maximumLength) { data, eof, error in
                completion(data, eof, error)
            }
            return
        }
        let take = min(max(1, maximumLength), avail)
        let chunk: Data
        if pendingPayloadOffset == 0 && take == pendingPayload.count {
            chunk = pendingPayload
            pendingPayload = Data()
        } else {
            let s = pendingPayload.startIndex + pendingPayloadOffset
            chunk = Data(pendingPayload[s..<(s + take)])
            pendingPayloadOffset += take
            if pendingPayloadOffset == pendingPayload.count {
                pendingPayload = Data()
                pendingPayloadOffset = 0
            } else if pendingPayloadOffset >= 65_536 && pendingPayloadOffset * 2 >= pendingPayload.count {
                pendingPayload.removeFirst(pendingPayloadOffset)
                pendingPayloadOffset = 0
            }
        }
        completion(chunk, false, nil)
    }

    private func fail(_ error: Error) {
        guard !failed else { return }
        failed = true
        failure = error
        let completion = openCompletion
        openCompletion = nil
        completion?(nil, error)
        if let pending = pendingReceive {
            pendingReceive = nil
            pending(nil, true, error)
        }
        failureHandler?(error)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            if let failure = self.failure {
                completion(failure)
                return
            }
            self.raw.send(data, completion: completion)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async {
            if let failure = self.failure {
                completion(nil, true, failure)
                return
            }
            guard self.responseParsed else {
                // fast-open 已把 handle 交给调用方，但 serverResponse 还没到。
                self.pendingReceive = completion
                self.pendingReceiveMax = maximumLength
                return
            }
            if self.pendingPayloadOffset < self.pendingPayload.count {
                self.deliverPending(maximumLength: maximumLength, completion: completion)
                return
            }
            self.raw.receive(maximumLength: maximumLength) { data, eof, error in
                completion(data, eof, error)
            }
        }
    }

    func finishSend() { raw.finishSend() }
    func cancel() {
        raw.cancel()
        onCancel?()
    }
}

/// Hysteria v1 UDP 会话：DATAGRAM 循环按 sessionID 分发，阻塞队列供引擎读取。
final class Hysteria1SwiftUDPSession: @unchecked Sendable {
    let sessionID: UInt32
    private weak var client: Hysteria1SwiftClient?
    private let associateStream: SwiftQUICStream
    private let lock = NSCondition()
    private var queue: [(payload: Data, address: String)] = []
    private var queueHead = 0
    private var closed = false
    private var defrag: [UInt16: (count: UInt8, parts: [UInt8: Data], createdAt: Date)] = [:]
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    init(client: Hysteria1SwiftClient, sessionID: UInt32,
         associateStream: SwiftQUICStream) {
        self.client = client
        self.sessionID = sessionID
        self.associateStream = associateStream
        watchAssociateStream()
    }

    private func watchAssociateStream() {
        associateStream.receive(maximumLength: 256) { [weak self] _, eof, error in
            guard let self else { return }
            if eof || error != nil {
                self.close()
                return
            }
            self.watchAssociateStream()
        }
    }

    func send(_ payload: Data, host: String, port: UInt16,
              completion: @escaping (Error?) -> Void) {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed {
            completion(DialerError.transport("Hysteria v1 UDP 会话已关闭"))
            return
        }
        guard let client else {
            completion(DialerError.transport("Hysteria v1 UDP 客户端已释放"))
            return
        }
        client.sendUDP(payload, host: host, port: port, sessionID: sessionID,
                       completion: completion)
    }

    func receive() -> (payload: Data, address: String)? {
        lock.lock()
        defer { lock.unlock() }
        while queueHead >= queue.count && !closed { lock.wait() }
        guard queueHead < queue.count else { return nil }
        let item = queue[queueHead]
        queue[queueHead] = (Data(), "")
        queueHead += 1
        if queueHead == queue.count {
            queue.removeAll(keepingCapacity: true)
            queueHead = 0
        } else if queueHead >= 64 && queueHead * 2 >= queue.count {
            queue.removeFirst(queueHead)
            queueHead = 0
        }
        return item
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        lock.lock()
        guard pushHandler == nil else { lock.unlock(); return false }
        let pending = Array(self.queue[queueHead...])
        self.queue.removeAll(keepingCapacity: false)
        queueHead = 0
        if closed {
            lock.unlock()
            queue.async {
                for item in pending { handler(item) }
                handler(nil)
            }
            return true
        }
        pushQueue = queue
        pushHandler = handler
        lock.unlock()
        if !pending.isEmpty {
            queue.async {
                for item in pending { handler(item) }
            }
        }
        return true
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.broadcast()
        lock.unlock()
        associateStream.cancel()
        client?.removeSession(sessionID)
        if let q, let h {
            q.async { h(nil) }
        }
    }

    func closeFromClient() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.broadcast()
        lock.unlock()
        if let q, let h {
            q.async { h(nil) }
        }
    }

    func deliver(messageID: UInt16, fragID: UInt8, fragCount: UInt8,
                 address: String, payload: Data) {
        if fragCount <= 1 {
            enqueue(payload, address)
            return
        }
        guard fragID < fragCount else { return }
        let now = Date()
        var entry: (count: UInt8, parts: [UInt8: Data], createdAt: Date)
        if let existing = defrag[messageID], existing.count == fragCount,
           now.timeIntervalSince(existing.createdAt) <= 10 {
            entry = existing
        } else {
            if !defrag.isEmpty {
                defrag = defrag.filter { now.timeIntervalSince($0.value.createdAt) <= 10 }
            }
            if defrag.count >= 256,
               let oldest = defrag.min(by: { $0.value.createdAt < $1.value.createdAt })?.key {
                defrag.removeValue(forKey: oldest)
            }
            entry = (fragCount, [:], now)
        }
        entry.parts[fragID] = payload
        if entry.parts.count >= Int(fragCount) {
            var totalLen = 0
            for index in 0..<fragCount {
                guard let part = entry.parts[index] else {
                    defrag[messageID] = entry
                    return
                }
                totalLen += part.count
            }
            var joined = Data(capacity: totalLen)
            for index in 0..<fragCount {
                joined.append(entry.parts[index]!)
            }
            defrag.removeValue(forKey: messageID)
            enqueue(joined, address)
        } else {
            defrag[messageID] = entry
        }
    }

    private func enqueue(_ payload: Data, _ address: String) {
        var pushTarget: (DispatchQueue, @Sendable ((payload: Data, address: String)?) -> Void)?
        lock.lock()
        if !closed {
            if let q = pushQueue, let h = pushHandler {
                pushTarget = (q, h)
            } else {
                if queue.count - queueHead >= 1024 {
                    queue[queueHead] = (Data(), "")
                    queueHead += 1
                    if queueHead >= 64 && queueHead * 2 >= queue.count {
                        queue.removeFirst(queueHead)
                        queueHead = 0
                    }
                }
                queue.append((payload, address))
                lock.signal()
            }
        }
        lock.unlock()
        if let (q, h) = pushTarget {
            q.async { h((payload, address)) }
        }
    }
}
