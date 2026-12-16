import Foundation
import Network

/// Hysteria2 原生客户端（SwiftQUIC 版）。
///
/// 协议见 apernet/hysteria core/v2；QUIC/TLS 在 SwiftQUIC 上：
///
///   1. QUIC/TLS1.3（ALPN h3，SNI 独立配置）；
///   2. 最小 HTTP/3 认证：控制单向流（SETTINGS）+ `POST https://hysteria/auth`，
///      请求头 `hysteria-auth` / `hysteria-cc-rx` / `hysteria-padding`，
///      响应 233 表示通过，并带 `hysteria-udp` / `hysteria-cc-rx`；
///   3. TCP：每条连接一条双向流，首帧 TCPRequest（varint 0x401 + 地址 +
///      padding），服务端回 TCPResponse 后是裸字节；
///   4. UDP：QUIC DATAGRAM 上的 udpMessage（sessionID/packetID/fragID/
///      fragCount/地址/数据），大包分片；
///   5. 发送侧拥塞控制：配置 up 时用 SwiftQUIC 的 Brutal（固定速率），
///      down 只通过 Hysteria-CC-RX 告诉服务端下行速率；
///   6. salamander/gecko 混淆在包连接层完成（`QUICPacketTransform`，
///      复用 HysteriaQUICC.mm 的 HQObfsCodec），端口跳跃用
///      `migrateToNewPath(port:)` 换一条到新服务端端口的 QUIC 路径。
///
/// 线程：内部串行队列；对外回调在该队列上执行，拨号器再切回引擎队列。
/// `receive()` 是阻塞调用，不能从内部回调里调用。
final class Hysteria2SwiftClient: Hysteria2ClientBackend, @unchecked Sendable {
    private let server: String
    private let port: UInt16
    private let sni: String
    private let insecure: Bool
    private let auth: String
    private let downBps: UInt64
    private let upBps: UInt64
    private let obfsType: String
    private let obfsPassword: String
    private let geckoMin: Int
    private let geckoMax: Int
    private let hopRanges: [ClosedRange<UInt16>]
    private let hopMinSeconds: Double
    private let hopMaxSeconds: Double
    private let maxDatagramSize: Int
    /// ECH：已解码的 ECHConfigList；nil 表示不开 ECH。
    private let echConfigList: Data?
    /// mTLS 客户端证书；空表示不做客户端认证。
    private let clientCertificate: QUICClientCertificate
    /// 证书 SHA-256 指纹 pinning（64 位十六进制）。
    private let fingerprint: String
    /// 可选：强制绑定出口网卡名。
    private let interfaceName: String
    /// 可选：目标解析地址族（dual/ipv4/ipv6/ipv4-prefer/ipv6-prefer）。
    private let ipVersion: String

    private let queue: DispatchQueue = {
        let queue = DispatchQueue(label: "com.alick.flame.hysteria2.swift")
        queue.setSpecific(key: Hysteria2SwiftClient.queueKey, value: 1)
        return queue
    }()
    private static let queueKey = DispatchSpecificKey<UInt8>()
    private let stateLock = NSLock()
    private var stateUsable = true
    private var stateUDPEnabled = false

    private var connection: SwiftQUICConnection?
    private var datagrams: SwiftQUICDatagramTransport?
    private var controlStream: SwiftQUICStream?
    private var authStream: SwiftQUICStream?
    private var authReader = Hysteria2H3.ResponseReader()
    private var authBytesReceived = 0
    private var started = false
    private var ready = false
    private var failure: Error?
    private var cancelled = false
    private var currentPort: UInt16
    private var migrating = false
    private var hopTimer: DispatchSourceTimer?
    /// 连接失败/空闲关闭时通知上层拨号器及时释放引用。
    var onInvalidated: (@Sendable () -> Void)?

    private var pendingStreams: [(host: String, port: UInt16,
                                  completion: (any Hysteria2StreamHandle?, Error?) -> Void)] = []
    private var pendingUDP: [(any Hysteria2UDPHandle?, Error?) -> Void] = []
    private var sessions: [UInt32: Hysteria2SwiftUDPSession] = [:]
    /// 已交给上层、尚未取消的 TCP 流；有打开的空闲流时不能把连接关闭误判成无活跃工作。
    private var activeStreamHandles: Set<ObjectIdentifier> = []
    private var nextSessionID: UInt32

    /// 待发 UDP 数据报：`sendUDP` 只入队，drain 到客户端 queue 后统一构造帧并发送。
    /// 列表与 `udpDrainScheduled` 由 `udpSendLock` 保护，`sendUDP` 可从任意线程调用。
    private struct PendingUDPDatagram {
        let payload: Data
        let host: String
        let port: UInt16
        let sessionID: UInt32
        let completion: (Error?) -> Void
    }

    /// 待发列表上限：满后新数据报不入队，按丢弃处理。
    private static let maxPendingUDPDatagrams = 256
    private let udpSendLock = NSLock()
    private var pendingUDPDatagrams: [PendingUDPDatagram] = []
    private var udpDrainScheduled = false
    private var droppedUDPDatagrams = 0

    init(server: String, port: UInt16, sni: String, insecure: Bool, auth: String,
         downBps: UInt64, upBps: UInt64, obfsType: String, obfsPassword: String,
         geckoMin: Int, geckoMax: Int, portRanges: [ClosedRange<UInt16>],
         hopMinSeconds: Double, hopMaxSeconds: Double,
         maxDatagramSize: Int = 1200,
         echConfigList: Data?, clientCertificate: QUICClientCertificate,
         fingerprint: String = "", interfaceName: String = "", ipVersion: String = "dual") {
        self.server = server
        self.port = port
        self.sni = sni
        self.insecure = insecure
        self.auth = auth
        self.downBps = downBps
        self.upBps = upBps
        self.obfsType = obfsType
        self.obfsPassword = obfsPassword
        self.geckoMin = geckoMin
        self.geckoMax = geckoMax
        self.hopRanges = portRanges
        self.hopMinSeconds = hopMinSeconds
        self.hopMaxSeconds = hopMaxSeconds
        self.maxDatagramSize = maxDatagramSize
        self.echConfigList = echConfigList
        self.clientCertificate = clientCertificate
        self.fingerprint = fingerprint
        self.interfaceName = interfaceName
        self.ipVersion = ipVersion
        // 首次建连优先从 hopRanges 随机选端口
        self.currentPort = Hysteria2Dialer.randomPort(in: portRanges) ?? port
        var id = UInt32.random(in: 1...UInt32.max)
        if id == 0 { id = 1 }
        self.nextSessionID = id
    }

    // MARK: - 公共接口

    var udpEnabled: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return stateUDPEnabled
    }

    var usable: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return stateUsable
    }

    func openStream(toHost host: String, port targetPort: UInt16,
                    completion: @escaping (any Hysteria2StreamHandle?, Error?) -> Void) {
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

    func createUDPSession(completion: @escaping (any Hysteria2UDPHandle?, Error?) -> Void) {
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

    // MARK: - 连接与认证

    private func startIfNeeded() {
        if started || cancelled { return }
        started = true
        var config = SwiftQUICConnection.Configuration(alpn: ["h3"])
        config.serverName = sni.isEmpty ? nil : sni
        config.insecure = insecure
        config.echConfigList = echConfigList
        config.pinnedCertificateSHA256 = fingerprint.isEmpty ? nil : fingerprint
        config.interfaceName = interfaceName
        config.ipVersion = ipVersion
        if !clientCertificate.isEmpty {
            config.clientCertificatePEM = clientCertificate.certificatePEM
            config.clientPrivateKeyPEM = clientCertificate.privateKeyPEM
        }
        config.initialMaxData = 32 * 1024 * 1024
        config.initialMaxStreamData = 16 * 1024 * 1024
        config.maxDatagramSize = maxDatagramSize
        config.idleTimeout = 30
        config.keepAliveInterval = 10
        // UDPFlow 默认给 443 端口 UDP 长流 120s 空闲超时（UDPTimeoutConfig.quic）。
        // 保活窗口必须覆盖它：若 60s 就停止保活，连接会在 UDP 会话被回收前
        // 因 QUIC 空闲回收而关闭，触发会话内的 E 级错误。
        config.keepAliveMaxIdle = 120
        if upBps > 0 {
            config.congestionControl = .brutal
            config.brutalTXRate = upBps * 8
            config.brutalRXRate = downBps * 8
        } else {
            config.congestionControl = .bbr
        }
        if !obfsType.isEmpty {
            // 复用 HysteriaQUICC.mm 的 HQObfsCodec（包连接层）。
            if let codec = HQObfsCodec(type: obfsType, password: obfsPassword,
                                       minPacket: geckoMin, maxPacket: geckoMax) {
                config.packetTransform = Hysteria2PacketTransform(codec: codec)
            } else {
                fail(DialerError.badConfig("hysteria2 不支持的 obfs=\(obfsType)"))
                return
            }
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
                    let isGracefulClose = (closeReason as? QUICError)?.isGracefulClose == true
                    // 保留关闭原因（例如服务端拒绝客户端证书的 TLS alert
                    // 116），不能把它糊成「QUIC 连接已关闭」。
                    let reason = closeReason.map { "\($0)" }
                        ?? "QUIC 连接已关闭"
                    self.fail(DialerError.transport(reason), isNormalClose: isGracefulClose)
                }
            }
        }
        connection.start { [weak self] result in
            guard let self else { return }
            switch result {
            case .success:
                if self.echConfigList != nil {
                    // ECH 证据：ECH 请求了但服务端没接受时桥会让握手直接失败，
                    // 到这里说明 ECH 协商结果确定，写日志供自检断言。
                    let stats = connection.statistics()
                    Diag.log("hysteria", "ECH_ACCEPTED=\(stats.echAccepted ? 1 : 0) "
                             + "server=\(self.server):\(self.port) sni=\(self.sni)")
                }
                self.beginAuthentication()
            case .failure(let error):
                self.fail(DialerError.transport("QUIC 握手失败：\(error)"))
            }
        }
    }

    private func beginAuthentication() {
        guard let connection else {
            fail(DialerError.transport("QUIC 连接已释放"))
            return
        }
        let datagrams = connection.openDatagramTransport()
        self.datagrams = datagrams
        startDatagramLoop()
        // HTTP/3 控制流：type 0x00 + SETTINGS（空的，表示 QPACK 动态表容量 0）。
        // 控制流是 critical stream，不能 FIN。
        let control = connection.openUnidirectionalStream()
        controlStream = control
        control.send(Hysteria2H3.controlStreamPrefix()) { error in
            if let error {
                self.fail(DialerError.transport("HTTP/3 控制流失败：\(error)"))
            }
        }

        let stream = connection.openStream()
        authStream = stream
        authBytesReceived = 0
        let padding = Hysteria2SwiftClient.randomPadding(minimum: 256, maximum: 2048)
        let block = Hysteria2QPACK.authRequest(auth: auth, ccRx: downBps,
                                               padding: padding)
        let authFrame = Hysteria2H3.headersFrame(block)
        let authFrameBytes = authFrame.count
        stream.send(authFrame) { error in
            if let error {
                self.fail(DialerError.transport("HTTP/3 认证请求发送失败：\(error)"))
            }
        }
        stream.finishSend()
        let authTimeout = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.queue.async {
                if !self.ready {
                    if let stats = self.connection?.statistics() {
                        let hsMs = Int((stats.handshakeDuration * 1000).rounded())
                        let rttMs = Int((stats.smoothedRTT * 1000).rounded())
                        let obfsTag = self.obfsType.isEmpty ? "-" : self.obfsType
                        let closeTag = self.connection?.closeReason.map { "\($0)" } ?? "-"
                        Hysteria2SwiftLog.log(
                            "认证超时诊断 \(self.server):\(self.currentPort) sni=\(self.sni) obfs=\(obfsTag) "
                            + "alpn=\(stats.negotiatedALPN) hs=\(hsMs)ms rtt=\(rttMs)ms "
                            + "tx=\(stats.packetsSent)pkt/\(stats.bytesSent)B rx=\(stats.packetsReceived)pkt/\(stats.bytesReceived)B "
                            + "lost=\(stats.packetsLost) pto=\(stats.ptoCount) inFlight=\(stats.bytesInFlight)B "
                            + "cwnd=\(stats.congestionWindow)B cc=\(stats.congestionControl) "
                            + "peerMaxData=\(stats.peerMaxData) peerMaxBidi=\(stats.peerMaxStreamsBidi) "
                            + "authFrame=\(authFrameBytes)B authRx=\(self.authBytesReceived)B close=\(closeTag)"
                        )
                    }
                    self.fail(DialerError.transport("HTTP/3 认证响应超时"))
                }
            }
        }
        queue.asyncAfter(deadline: .now() + 10, execute: authTimeout)
        readAuthResponse(timeoutWork: authTimeout)
    }

    private func readAuthResponse(timeoutWork: DispatchWorkItem) {
        guard let authStream else {
            timeoutWork.cancel()
            return
        }
        authStream.receive(maximumLength: 8192) { data, eof, error in
            if let error {
                timeoutWork.cancel()
                self.fail(DialerError.transport("HTTP/3 认证响应失败：\(error)"))
                return
            }
            if let data {
                self.authBytesReceived += data.count
                do {
                    if let fields = try self.authReader.feed(data) {
                        timeoutWork.cancel()
                        self.finishAuthentication(fields)
                        return
                    }
                } catch {
                    timeoutWork.cancel()
                    self.fail(DialerError.transport("HTTP/3 认证响应解析失败：\(error)"))
                    return
                }
            }
            if eof {
                timeoutWork.cancel()
                self.fail(DialerError.transport("HTTP/3 认证响应在完成之前结束"))
            } else {
                self.readAuthResponse(timeoutWork: timeoutWork)
            }
        }
    }

    private func finishAuthentication(_ fields: [(String, String)]) {
        var status = 0
        var udp = false
        var serverRx: UInt64 = 0
        var ccRxAuto = false
        for (name, value) in fields {
            switch name.lowercased() {
            case ":status":
                status = Int(value) ?? 0
            case "hysteria-udp":
                udp = value == "true" || value == "1"
            case "hysteria-cc-rx":
                let trimmed = value.trimmingCharacters(in: .whitespaces).lowercased()
                if trimmed == "auto" {
                    ccRxAuto = true
                } else {
                    serverRx = UInt64(trimmed) ?? 0
                }
            default:
                break
            }
        }
        guard status == 233 else {
            fail(DialerError.rejected("Hysteria2 认证被拒绝（HTTP \(status)）"))
            return
        }
        let ccDesc: String
        if ccRxAuto || upBps == 0 {
            connection?.switchCongestionControl(to: .bbr)
            ccDesc = "bbr"
        } else {
            let actualTx = serverRx > 0 ? min(upBps, serverRx) : upBps
            connection?.switchCongestionControl(to: .brutal, brutalTXBitsPerSecond: actualTx * 8)
            ccDesc = "brutal(\(actualTx * 8)bps)"
        }
        Hysteria2SwiftLog.log("认证通过 udp=\(udp) server_rx=\(serverRx) cc_auto=\(ccRxAuto) "
                              + "tx=\(upBps * 8)bps cc=\(ccDesc)")
        stateLock.lock()
        stateUDPEnabled = udp
        stateLock.unlock()
        ready = true
        authStream = nil
        startHopTimer()
        let streams = pendingStreams
        pendingStreams.removeAll()
        for item in streams {
            openStreamNow(host: item.host, port: item.port, completion: item.completion)
        }
        let udpRequests = pendingUDP
        pendingUDP.removeAll()
        for completion in udpRequests { createUDPSessionNow(completion) }
    }

    private func openStreamNow(host: String, port targetPort: UInt16,
                               completion: @escaping (any Hysteria2StreamHandle?, Error?) -> Void) {
        guard let connection else {
            completion(nil, DialerError.transport("QUIC 连接已释放"))
            return
        }
        let raw = connection.openStream()
        let handle = Hysteria2SwiftStreamHandle(raw: raw, queue: queue)
        let handleID = ObjectIdentifier(handle)
        activeStreamHandles.insert(handleID)
        handle.onCancel = { [weak self] in
            self?.queue.async { self?.activeStreamHandles.remove(handleID) }
        }
        handle.begin(host: host, port: targetPort) { [weak self] stream, error in
            if stream == nil {
                self?.activeStreamHandles.remove(handleID)
            }
            completion(stream, error)
        }
    }

    private func createUDPSessionNow(_ completion: @escaping (any Hysteria2UDPHandle?, Error?) -> Void) {
        stateLock.lock()
        let udp = stateUDPEnabled
        stateLock.unlock()
        guard udp else {
            completion(nil, DialerError.rejected("服务端未启用 Hysteria2 UDP"))
            return
        }
        var id = nextSessionID
        while sessions[id] != nil { id = id &+ 1 }
        nextSessionID = id &+ 1
        let session = Hysteria2SwiftUDPSession(client: self, sessionID: id)
        sessions[id] = session
        completion(session, nil)
    }

    fileprivate func removeSession(_ id: UInt32) {
        queue.async { self.sessions.removeValue(forKey: id) }
    }

    // MARK: - 失败 / 关闭

    private func fail(_ error: Error, isNormalClose: Bool = false) {
        if DispatchQueue.getSpecific(key: Hysteria2SwiftClient.queueKey) == nil {
            queue.async { self.fail(error, isNormalClose: isNormalClose) }
            return
        }
        let wasReady = ready
        let hadActiveWork = !pendingStreams.isEmpty || !pendingUDP.isEmpty
            || !sessions.isEmpty || !activeStreamHandles.isEmpty
        if failure == nil { failure = error }
        stateLock.lock()
        stateUsable = false
        stateUDPEnabled = false
        stateLock.unlock()
        ready = false
        hopTimer?.cancel()
        hopTimer = nil
        let streams = pendingStreams
        pendingStreams.removeAll()
        for item in streams { item.completion(nil, error) }
        let udpRequests = pendingUDP
        pendingUDP.removeAll()
        for completion in udpRequests { completion(nil, error) }
        let failedDatagrams = failPendingUDPDatagrams(error)
        for session in sessions.values { session.closeFromClient() }
        sessions.removeAll()
        activeStreamHandles.removeAll()
        let conn = connection
        connection = nil
        datagrams = nil
        controlStream = nil
        authStream = nil
        let invalidated = onInvalidated
        onInvalidated = nil
        conn?.close()
        if isNormalClose && wasReady && !hadActiveWork && failedDatagrams == 0 {
            Hysteria2SwiftLog.log(.verbose, "连接正常关闭：\(error)")
        } else {
            Hysteria2SwiftLog.log("失败 \(error)")
        }
        invalidated?()
    }

    /// 连接失败/关闭时把尚未 drain 的 UDP 数据报 completion 全部收尾，
    /// 否则排队中的数据报会永远没有回调（UDPFlow 的发送等待会泄漏）。
    @discardableResult
    private func failPendingUDPDatagrams(_ error: Error) -> Int {
        udpSendLock.lock()
        let pending = pendingUDPDatagrams
        pendingUDPDatagrams.removeAll(keepingCapacity: true)
        udpSendLock.unlock()
        for item in pending { item.completion(error) }
        return pending.count
    }

    private func shutdown() {
        guard !cancelled else { return }
        cancelled = true
        stateLock.lock()
        stateUsable = false
        stateUDPEnabled = false
        stateLock.unlock()
        hopTimer?.cancel()
        hopTimer = nil
        for session in sessions.values { session.closeFromClient() }
        sessions.removeAll()
        activeStreamHandles.removeAll()
        let error = DialerError.transport("Hysteria2 客户端已关闭")
        let streams = pendingStreams
        pendingStreams.removeAll()
        for item in streams { item.completion(nil, error) }
        let udpRequests = pendingUDP
        pendingUDP.removeAll()
        for completion in udpRequests { completion(nil, error) }
        failPendingUDPDatagrams(error)
        let conn = connection
        connection = nil
        datagrams = nil
        controlStream = nil
        authStream = nil
        onInvalidated = nil
        conn?.close()
    }

    // MARK: - UDP DATAGRAM

    private func startDatagramLoop() {
        guard let datagrams else { return }
        datagrams.receive { [weak self] data, error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    // 与 fail() 的 hadActiveWork 口径一致：无活跃工作时才降级，
                    // 否则同一关闭原因在两处一条 verbose、一条错误级，自相矛盾。
                    if (error as? QUICError)?.isGracefulClose == true, self.sessions.isEmpty,
                       self.activeStreamHandles.isEmpty, self.pendingStreams.isEmpty,
                       self.pendingUDP.isEmpty {
                        Hysteria2SwiftLog.log(.verbose, "DATAGRAM 连接正常关闭：\(error)")
                    } else {
                        Hysteria2SwiftLog.log("DATAGRAM 接收结束 \(error)")
                    }
                    return
                }
                if let data { self.handleDatagram(data) }
                self.startDatagramLoop()
            }
        }
    }

    private func handleDatagram(_ data: Data) {
        var offset = 0
        guard let sessionID = readU32(data, &offset),
              let packetID = readU16(data, &offset),
              let fragID = readU8(data, &offset),
              let fragCount = readU8(data, &offset),
              let addrLength = readVarint(data, &offset),
              addrLength <= 2048,
              offset + Int(addrLength) <= data.count else { return }
        let addrStart = data.startIndex + offset
        let addrEnd = addrStart + Int(addrLength)
        let address = String(decoding: data[addrStart..<addrEnd], as: UTF8.self)
        offset += Int(addrLength)
        let payload = Data(data[addrEnd..<data.endIndex])
        guard let session = sessions[sessionID] else { return }
        session.deliver(packetID: packetID, fragID: fragID, fragCount: fragCount,
                        address: address, payload: payload)
    }

    /// 把数据报追加进待发列表；只有列表从空变非空时才在客户端 queue 上安排一次
    /// drain。高 PPS 下每包只做一次加锁入队，不再每包一次 queue.async。
    fileprivate func sendUDP(_ payload: Data, host: String, port: UInt16,
                             sessionID: UInt32,
                             completion: @escaping (Error?) -> Void) {
        udpSendLock.lock()
        guard pendingUDPDatagrams.count < Hysteria2SwiftClient.maxPendingUDPDatagrams else {
            droppedUDPDatagrams += 1
            let dropped = droppedUDPDatagrams
            udpSendLock.unlock()
            completion(DialerError.transport(
                "Hysteria2 UDP 待发队列已满（上限 \(Hysteria2SwiftClient.maxPendingUDPDatagrams)），"
                + "已丢弃该数据报（累计 \(dropped)）"))
            return
        }
        pendingUDPDatagrams.append(PendingUDPDatagram(payload: payload, host: host,
                                                      port: port, sessionID: sessionID,
                                                      completion: completion))
        let needsDrain = !udpDrainScheduled
        if needsDrain { udpDrainScheduled = true }
        udpSendLock.unlock()
        if needsDrain { queue.async { self.drainUDPDatagrams() } }
    }

    /// 在客户端 queue 上处理一轮待发快照：每条仍按原逻辑构造帧、校验、分片、发送。
    /// `udpDrainScheduled` 保证同一时刻只有一个 drain；drain 期间新追加的数据报
    /// 由末尾的下一轮 drain 接走，不会丢，也不会为每包单独 queue.async。
    private func drainUDPDatagrams() {
        udpSendLock.lock()
        let batch = pendingUDPDatagrams
        pendingUDPDatagrams.removeAll(keepingCapacity: true)
        udpSendLock.unlock()

        let datagrams = self.datagrams
        // 对端 DATAGRAM 上限在同一条连接内稳定：整批只读一次，省掉每包一次
        // cross-queue 同步读取。
        let limit = datagrams?.maxDatagramSize ?? 0
        if let datagrams, limit > 0 {
            for item in batch {
                sendUDPDatagram(item, over: datagrams, limit: limit)
            }
        } else {
            let message = datagrams == nil
                ? "QUIC DATAGRAM 未就绪"
                : "服务端未启用 QUIC DATAGRAM"
            let error = DialerError.transport(message)
            for item in batch { item.completion(error) }
        }

        udpSendLock.lock()
        let needsNextDrain = !pendingUDPDatagrams.isEmpty
        if !needsNextDrain { udpDrainScheduled = false }
        udpSendLock.unlock()
        if needsNextDrain { queue.async { self.drainUDPDatagrams() } }
    }

    /// 构造一条 hysteria2 udpMessage（按需分片）交给 QUIC DATAGRAM 层。
    /// 校验与逐包发送时一致；completion 恰好调用一次。
    private func sendUDPDatagram(_ item: PendingUDPDatagram,
                                 over datagrams: SwiftQUICDatagramTransport,
                                 limit: Int) {
        let payload = item.payload
        let sessionID = item.sessionID
        // hysteria2 协议对单条 UDP 报文有硬上限：sing-quic 的
        // hysteria2/internal/protocol.MaxUDPSize = 4096（服务端收发两个方向
        // 都按它限制）。超过上限的载荷服务端会直接丢弃/关闭会话，客户端
        // 只会表现为回显超时；这里按协议上限明确报错。
        guard payload.count <= 4096 else {
            item.completion(DialerError.badConfig(
                "hysteria2 UDP 载荷 \(payload.count)B 超过协议上限 4096B"))
            return
        }
        let address = Hysteria2SwiftClient.address(item.host, item.port)
        let addrUTF8 = address.utf8
        let addrCount = addrUTF8.count
        let addrLenVarintLen = QUICVarint.length(UInt64(addrCount))
        let headerSize = 8 + addrLenVarintLen + addrCount
        guard headerSize + 1 <= limit else {
            item.completion(DialerError.badConfig("UDP 目标地址过长"))
            return
        }
        let maxPayload = limit - headerSize
        let fragments = max(1, (payload.count + maxPayload - 1) / maxPayload)
        guard fragments <= 255 else {
            item.completion(DialerError.transport("UDP 载荷过大"))
            return
        }
        let packetID = UInt16.random(in: 1...UInt16.max)

        @inline(__always)
        func buildFragment(index: Int, start: Int, end: Int) -> Data {
            let chunkLen = end - start
            var message = Data(capacity: headerSize + chunkLen)
            var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                UInt8((sessionID >> 24) & 0xff),
                UInt8((sessionID >> 16) & 0xff),
                UInt8((sessionID >> 8) & 0xff),
                UInt8(sessionID & 0xff),
                UInt8((packetID >> 8) & 0xff),
                UInt8(packetID & 0xff),
                UInt8(index),
                UInt8(fragments)
            )
            withUnsafeBytes(of: &hdr) { message.append(contentsOf: $0) }
            message.append(contentsOf: QUICVarint.encode(UInt64(addrCount)))
            message.append(contentsOf: addrUTF8)
            if chunkLen > 0 {
                let s = payload.startIndex + start
                message.append(payload[s..<(s + chunkLen)])
            }
            return message
        }

        // 单片快速路径（绝大多数 UDP 报文）：省略 NSLock / DispatchGroup 与额外队列切换。
        if fragments == 1 {
            let message = buildFragment(index: 0, start: 0, end: payload.count)
            datagrams.send(message, completion: item.completion)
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
        group.notify(queue: queue) {
            errorLock.lock()
            let error = firstError
            errorLock.unlock()
            item.completion(error)
        }
    }

    // MARK: - 端口跳跃

    private var totalHopPortCount: Int {
        hopRanges.reduce(0) { $0 + Int($1.upperBound) - Int($1.lowerBound) + 1 }
    }

    private func startHopTimer() {
        guard totalHopPortCount > 1, hopMinSeconds > 0 else { return }
        scheduleNextHop()
    }

    private func scheduleNextHop() {
        guard !cancelled, failure == nil, totalHopPortCount > 1, hopMinSeconds > 0 else { return }
        hopTimer?.cancel()
        let delay = hopMaxSeconds > hopMinSeconds
            ? Double.random(in: hopMinSeconds...hopMaxSeconds)
            : hopMinSeconds
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + delay)
        timer.setEventHandler { [weak self] in
            self?.performHop()
            self?.scheduleNextHop()
        }
        timer.resume()
        hopTimer = timer
    }

    private func performHop() {
        guard let connection, ready, !migrating else { return }
        guard let target = Hysteria2Dialer.randomPort(in: hopRanges, excluding: currentPort),
              target != currentPort else { return }
        migrating = true
        connection.switchUDPPath(port: target, keepPreviousFor: 10) { result in
            self.queue.async {
                self.migrating = false
                switch result {
                case .success:
                    self.currentPort = target
                    Hysteria2SwiftLog.log("端口跳跃成功 \(self.currentPort)")
                case .failure(let error):
                    Hysteria2SwiftLog.log("端口跳跃失败 \(target)：\(error)")
                }
            }
        }
    }

    // MARK: - 小工具

    static func address(_ host: String, _ port: UInt16) -> String {
        let formatted = host.contains(":") ? "[\(host)]" : host
        return "\(formatted):\(port)"
    }

    static func randomPadding(minimum: Int, maximum: Int) -> String {
        let characters = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        let count = Int.random(in: minimum..<max(maximum, minimum + 1))
        return String((0..<count).map { _ in characters.randomElement()! })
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

    private func readU8(_ data: Data, _ offset: inout Int) -> UInt8? {
        guard offset < data.count else { return nil }
        let v = data[data.startIndex + offset]
        offset += 1
        return v
    }

    private func readU16(_ data: Data, _ offset: inout Int) -> UInt16? {
        guard offset + 2 <= data.count else { return nil }
        let b = data.startIndex + offset
        offset += 2
        return UInt16(data[b]) << 8 | UInt16(data[b + 1])
    }

    private func readU32(_ data: Data, _ offset: inout Int) -> UInt32? {
        guard offset + 4 <= data.count else { return nil }
        let b = data.startIndex + offset
        offset += 4
        return UInt32(data[b]) << 24 | UInt32(data[b + 1]) << 16
            | UInt32(data[b + 2]) << 8 | UInt32(data[b + 3])
    }

    private func readVarint(_ data: Data, _ offset: inout Int) -> UInt64? {
        guard offset < data.count else { return nil }
        let b = data.startIndex + offset
        let first = data[b]
        let length = 1 << Int(first >> 6)
        guard offset + length <= data.count else { return nil }
        var value = UInt64(first & 0x3f)
        for index in 1..<length {
            value = value << 8 | UInt64(data[b + index])
        }
        offset += length
        return value
    }
}

enum Hysteria2SwiftLog {
    private static let trace = ProcessInfo.processInfo.environment["FLAME_HY2_TRACE"] == "1"

    static func log(_ message: String) {
        Diag.log("hysteria", "swift: \(message)")
        guard trace else { return }
        FileHandle.standardError.write(Data(("[hy2-swift] " + message + "\n").utf8))
    }

    static func log(_ level: Diag.Level, _ message: String) {
        Diag.log(level, "hysteria", "swift: \(message)")
        guard trace else { return }
        FileHandle.standardError.write(Data(("[hy2-swift] " + message + "\n").utf8))
    }
}

/// Hysteria2 的包连接层混淆（salamander/gecko），直接复用 C++ 实现。
final class Hysteria2PacketTransform: QUICPacketTransform, @unchecked Sendable {
    private let codec: HQObfsCodec

    init(codec: HQObfsCodec) { self.codec = codec }

    func encode(_ packet: Data) -> [Data] {
        codec.wrapOutgoing(packet)
    }

    func decode(_ packet: Data) -> Data? {
        codec.unwrapIncoming(packet)
    }
}

/// 一条 Hysteria2 TCP 流：先写 TCPRequest，之后是裸字节。
///
/// TCPResponse 是**惰性**解析的：官方 hysteria2 服务端在 dial 成功后会立刻
/// 写 TCPResponse，而 metacubex/sing-quic 的服务端要等到它第一次给客户端写
/// 数据时才一起写（其自家客户端也是把请求/响应放在首次 Write/Read 时才
/// 处理）。如果 open 阶段死等 TCPResponse，客户端先说话的目标（TCP echo、
/// HTTP 代理目标等）会和这类服务端互相等死。所以：open 在 TCPRequest
/// 发出后即成功；首次 receive 先剥掉 TCPResponse 前缀再交数据。
final class Hysteria2SwiftStreamHandle: Hysteria2StreamHandle, @unchecked Sendable {
    private let raw: SwiftQUICStream
    private let queue: DispatchQueue
    private var responseParsed = false
    private var responseBuffer = Data()
    private var pendingPayload = Data()
    private var pendingPayloadOffset = 0
    private var failed = false
    private var failure: Error?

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

    func begin(host: String, port: UInt16,
               completion: @escaping (any Hysteria2StreamHandle?, Error?) -> Void) {
        let address = Hysteria2SwiftClient.address(host, port)
        var request = Data(QUICVarint.encode(0x401))
        request.append(contentsOf: QUICVarint.encode(UInt64(address.utf8.count)))
        request.append(contentsOf: Array(address.utf8))
        let padding = Hysteria2SwiftClient.randomPadding(minimum: 64, maximum: 512)
        request.append(contentsOf: QUICVarint.encode(UInt64(padding.utf8.count)))
        request.append(contentsOf: Array(padding.utf8))
        Hysteria2SwiftLog.log("stream \(raw.id) TCPRequest \(address)")
        raw.send(request) { error in
            self.queue.async {
                if let error {
                    self.fail(DialerError.transport("TCPRequest 发送失败：\(error)"))
                    completion(nil, error)
                    return
                }
                completion(self, nil)
            }
        }
    }

    // MARK: TCPResponse 前缀解析

    private func readResponsePrefix(maximumLength: Int,
                                    completion: @escaping (Data?, Bool, Error?) -> Void) {
        raw.receive(maximumLength: 4096) { data, eof, error in
            self.queue.async {
                if let error {
                    self.fail(DialerError.transport("TCPResponse 读取失败：\(error)"))
                    completion(nil, true, error)
                    return
                }
                if let data, !data.isEmpty { self.responseBuffer.append(data) }
                if self.parseResponse() {
                    if let failure = self.failure {
                        completion(nil, true, failure)
                    } else {
                        self.deliverOrRead(maximumLength: maximumLength,
                                           completion: completion)
                    }
                    return
                }
                if eof {
                    let error = DialerError.transport("TCPResponse 在完成之前结束")
                    self.fail(error)
                    completion(nil, true, error)
                    return
                }
                self.readResponsePrefix(maximumLength: maximumLength,
                                        completion: completion)
            }
        }
    }

    /// 返回 true 表示响应已完整解析（成功或拒绝）。
    private func parseResponse() -> Bool {
        guard responseBuffer.count >= 1 else { return false }
        let status = responseBuffer[0]
        var offset = 1
        guard let messageLength = readVarint(responseBuffer, &offset) else { return false }
        guard messageLength <= 2048 else {
            fail(DialerError.transport("TCPResponse 消息过长"))
            return true
        }
        guard responseBuffer.count >= offset + Int(messageLength) else { return false }
        let message = String(data: responseBuffer[offset..<offset + Int(messageLength)],
                             encoding: .utf8) ?? ""
        offset += Int(messageLength)
        guard let paddingLength = readVarint(responseBuffer, &offset) else { return false }
        guard paddingLength <= 4096 else {
            fail(DialerError.transport("TCPResponse padding 过长"))
            return true
        }
        guard responseBuffer.count >= offset + Int(paddingLength) else { return false }
        offset += Int(paddingLength)
        responseParsed = true
        if status != 0 {
            fail(DialerError.rejected("Hysteria2 服务端拒绝：\(message)"))
            return true
        }
        if offset < responseBuffer.count {
            pendingPayload = Data(responseBuffer[(responseBuffer.startIndex + offset)..<responseBuffer.endIndex])
            pendingPayloadOffset = 0
        } else {
            pendingPayload = Data()
            pendingPayloadOffset = 0
        }
        responseBuffer = Data()
        Hysteria2SwiftLog.log("stream \(raw.id) TCPResponse 就绪 payload=\(pendingPayload.count)")
        return true
    }

    private func deliverOrRead(maximumLength: Int,
                               completion: @escaping (Data?, Bool, Error?) -> Void) {
        let available = pendingPayload.count - pendingPayloadOffset
        if available > 0 {
            let take = min(max(1, maximumLength), available)
            if pendingPayloadOffset == 0 && take == pendingPayload.count {
                let whole = pendingPayload
                pendingPayload = Data()
                completion(whole, false, nil)
                return
            }
            let start = pendingPayload.startIndex + pendingPayloadOffset
            let chunk = Data(pendingPayload[start..<(start + take)])
            pendingPayloadOffset += take
            if pendingPayloadOffset == pendingPayload.count {
                pendingPayload = Data()
                pendingPayloadOffset = 0
            } else if pendingPayloadOffset >= 65536 && pendingPayloadOffset * 2 >= pendingPayload.count {
                pendingPayload.removeFirst(pendingPayloadOffset)
                pendingPayloadOffset = 0
            }
            completion(chunk, false, nil)
            return
        }
        raw.receive(maximumLength: maximumLength) { data, eof, error in
            self.queue.async {
                if let error {
                    self.fail(error)
                    completion(nil, true, error)
                    return
                }
                completion(data, eof, nil)
            }
        }
    }

    private func fail(_ error: Error) {
        guard !failed else { return }
        failed = true
        failure = error
        failureHandler?(error)
    }

    private func readVarint(_ data: Data, _ offset: inout Int) -> UInt64? {
        guard offset < data.count else { return nil }
        let first = data[offset]
        let length = 1 << Int(first >> 6)
        guard offset + length <= data.count else { return nil }
        var value = UInt64(first & 0x3f)
        for index in 1..<length {
            value = value << 8 | UInt64(data[offset + index])
        }
        offset += length
        return value
    }

    // MARK: Hysteria2StreamHandle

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
                self.readResponsePrefix(maximumLength: maximumLength,
                                        completion: completion)
                return
            }
            self.deliverOrRead(maximumLength: maximumLength, completion: completion)
        }
    }

    func finishSend() { raw.finishSend() }
    func cancel() {
        raw.cancel()
        onCancel?()
    }
}

/// Hysteria2 UDP 会话：从客户端 DATAGRAM 循环收消息，按 sessionID 分发。
final class Hysteria2SwiftUDPSession: Hysteria2UDPHandle, @unchecked Sendable {
    let sessionID: UInt32
    private weak var client: Hysteria2SwiftClient?
    private let lock = NSCondition()
    private var queue: [(payload: Data, address: String)] = []
    private var queueHead = 0
    private var closed = false
    private var defrag: [UInt16: (count: UInt8, address: String?, parts: [UInt8: Data], createdAt: Date)] = [:]
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    init(client: Hysteria2SwiftClient, sessionID: UInt32) {
        self.client = client
        self.sessionID = sessionID
    }

    func send(_ payload: Data, host: String, port: UInt16,
              completion: @escaping (Error?) -> Void) {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed {
            completion(DialerError.transport("Hysteria2 UDP 会话已关闭"))
            return
        }
        guard let client else {
            completion(DialerError.transport("Hysteria2 UDP 客户端已释放"))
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

    func deliver(packetID: UInt16, fragID: UInt8, fragCount: UInt8,
                 address: String, payload: Data) {
        if fragCount <= 1 {
            enqueue(payload, address)
            return
        }
        guard fragID < fragCount else { return }
        let now = Date()
        var entry: (count: UInt8, address: String?, parts: [UInt8: Data], createdAt: Date)
        if let existing = defrag[packetID], existing.count == fragCount,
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
            entry = (fragCount, nil, [:], now)
        }
        if fragID == 0 {
            entry.address = address
        }
        entry.parts[fragID] = payload
        if entry.parts.count >= Int(fragCount) {
            var totalLen = 0
            for index in 0..<fragCount {
                guard let part = entry.parts[index] else {
                    defrag[packetID] = entry
                    return
                }
                totalLen += part.count
            }
            var joined = Data(capacity: totalLen)
            for index in 0..<fragCount {
                joined.append(entry.parts[index]!)
            }
            let finalAddress = entry.address ?? address
            defrag.removeValue(forKey: packetID)
            enqueue(joined, finalAddress)
        } else {
            defrag[packetID] = entry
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
