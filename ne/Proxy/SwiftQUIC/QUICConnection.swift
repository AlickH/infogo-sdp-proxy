import Foundation
import Network

/// 一个加密级别对应一个包号空间（0-RTT 与 1-RTT 共用 application 空间）。
enum QUICEncryptionLevel: Int, CaseIterable {
    case initial = 0
    case earlyData = 1
    case handshake = 2
    case application = 3

    var space: QUICPacketSpace {
        switch self {
        case .initial: return .initial
        case .earlyData, .application: return .application
        case .handshake: return .handshake
        }
    }
}

enum QUICPacketSpace: Int, CaseIterable {
    case initial = 0
    case handshake = 1
    case application = 2

    var encryptionLevel: QUICEncryptionLevel {
        switch self {
        case .initial: return .initial
        case .handshake: return .handshake
        case .application: return .application
        }
    }
}

/// qlog（JSON lines）。事件名沿用 qlog 的 transport:packet_sent 等，
/// 便于用 jq 或 qvis 直接查看。
final class QUICQLog {
    private let handle: FileHandle?

    init?(path: String) {
        let url = URL(fileURLWithPath: path)
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                 withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: path, contents: nil)
        guard let handle = FileHandle(forWritingAtPath: path) else { return nil }
        self.handle = handle
    }

    deinit {
        try? handle?.close()
    }

    func event(_ name: String, _ fields: [String: Any]) {
        guard let handle else { return }
        let object: [String: Any] = [
            "time": Date().timeIntervalSince1970 * 1000,
            "name": name,
            "data": fields,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: object,
                                                    options: [.sortedKeys]) else {
            return
        }
        handle.write(data)
        handle.write(Data([0x0a]))
    }
}

struct QUICStats {
    var packetsSent = 0
    var packetsReceived = 0
    var bytesSent = 0
    var bytesReceived = 0
    var packetsLost = 0
    var ptoCount = 0
    var smoothedRTT: Double = 0
    var latestRTT: Double = 0
    var congestionWindow = 0
    var bytesInFlight = 0
    var handshakeDuration: Double = 0
    var peerMaxData: UInt64 = 0
    var peerMaxStreamsBidi: UInt64 = 0
    var negotiatedALPN = ""
    var cipherSuite: UInt16 = 0
    var datagramsSent = 0
    var datagramsReceived = 0
    var datagramsDropped = 0
    var congestionControl = ""
    var pacingRate: Double = 0
    var ackRate: Double = 1
}

/// SwiftQUIC 的连接。所有状态都在内部串行队列上；公开方法可从任意线程调用，
/// 回调也在该队列上执行。
final class SwiftQUICConnection: @unchecked Sendable {
    enum State {
        case idle
        case connecting
        case connected
        case closing
        case closed
    }

    struct Configuration {
        /// SNI。nil/空表示不发 SNI（例如直接连 IP）。
        var serverName: String?
        var alpn: [String]
        var insecure: Bool = false
        var idleTimeout: Double = 30
        var handshakeTimeout: Double = 15
        /// 设置后把 qlog 写进该文件。
        var qlogPath: String?
        /// 单个 UDP 数据报的目标上限（QUIC 要求至少 1200）。
        var maxDatagramSize: Int = 1200
        /// 本端接收窗口。
        var initialMaxData: UInt64 = 4 * 1024 * 1024
        var initialMaxStreamData: UInt64 = 1024 * 1024
        /// 拥塞控制：newreno（默认）/ brutal。
        var congestionControl: QUICCongestionControlKind = .newReno
        /// Brutal 发送速率（bit/s，客户端→服务端）。cc=brutal 时必须 > 0。
        var brutalTXRate: UInt64 = 0
        /// Brutal 接收速率（bit/s，服务端→客户端）。只用于配置对称性。
        var brutalRXRate: UInt64 = 0

        init(alpn: [String]) {
            self.alpn = alpn
        }
    }

    let host: String
    let port: UInt16
    let configuration: Configuration
    let queue: DispatchQueue

    private(set) var state: State = .idle
    var onStateChange: ((State) -> Void)?

    private var transport: NWConnection?
    private var transportReady = false
    private var tls: QUICTLSClient?
    private var startCompletion: ((Result<Void, Error>) -> Void)?
    private var startTime: Double = 0
    private var connectedOnce = false

    // 连接 ID 与密钥
    private var sourceConnectionID: [UInt8] = []
    private var destinationConnectionID: [UInt8] = []
    private var originalDestinationConnectionID: [UInt8] = []
    private var serverConnectionID: [UInt8]?
    private var retryDestinationConnectionID: [UInt8]?
    private var token: [UInt8] = []
    private var retried = false
    private var versionNegotiated = false
    private var initialKeys: (read: QUICPacketProtection, write: QUICPacketProtection)?
    private var handshakeKeys = QUICKeySet()
    private var applicationKeys = QUICKeySet()
    private var discardInitialKeys = false
    private var discardHandshakeKeys = false
    private var peerTransportParameters: QUICPeerTransportParameters?

    // 包号/ACK/丢失恢复
    private var nextPacketNumber: [QUICPacketSpace: UInt64] = [.initial: 0,
                                                               .handshake: 0,
                                                               .application: 0]
    private var largestSentPacketNumber: [QUICPacketSpace: UInt64] = [:]
    private var ackStates: [QUICPacketSpace: QUICAckState] = [.initial: QUICAckState(),
                                                              .handshake: QUICAckState(),
                                                              .application: QUICAckState()]
    private var sentPackets: [QUICPacketSpace: [UInt64: QUICSentPacket]] = [.initial: [:],
                                                                             .handshake: [:],
                                                                             .application: [:]]

    private var smoothedRTT = 0.1
    private var rttVariance = 0.05
    private var latestRTT = 0.1
    private var minRTT = Double.infinity
    private var ptoCount = 0
    private var ptoDuration = 0.3
    private var maxAckDelay = 0.025

    // 拥塞控制（可插拔：NewReno / Brutal）
    private var congestionControl: QUICCongestionControl = QUICNewRenoCongestionControl()
    private var bytesInFlight = 0
    private var pendingLossCount = 0
    private var pendingLossBytes = 0
    /// 上次发送尝试是否只被 pacing 挡住（用于补一个准确的唤醒定时器）。
    private var sendBlockedByPacing = false

    // CRYPTO 发送/接收
    private var cryptoStreams: [QUICEncryptionLevel: QUICCryptoStream] = [:]
    private var cryptoReceivedNext: [QUICEncryptionLevel: UInt64] = [:]
    private var cryptoReceivedPending: [QUICEncryptionLevel: [(UInt64, [UInt8])]] = [:]

    // 流
    private var streams: [UInt64: QUICStreamState] = [:]
    private var nextLocalStreamID: UInt64 = 0
    private var peerMaxData: UInt64 = 0
    private var peerMaxStreamsBidi: UInt64 = 0
    private var localMaxData: UInt64 = 0
    private var receivedDataTotal: UInt64 = 0
    private var localMaxStreamData: UInt64 = 0
    private var flowControlDirty = false
    private var pendingControlFrames: [QUICFrame] = []

    // DATAGRAM（RFC 9221）：不重传、不参与流控。
    private var pendingDatagrams: [[UInt8]] = []
    private var datagramStates: [QUICDatagramState] = []
    /// 对端 transport parameter 里的 max_datagram_frame_size；0 表示不支持。
    private var peerMaxDatagramFrameSize: UInt64 = 0

    // 生命周期
    private var idleDeadline = Double.infinity
    private var timer: DispatchSourceTimer?
    private let queueKey = DispatchSpecificKey<UInt8>()
    private var stats = QUICStats()
    private let qlog: QUICQLog?
    private let debug = ProcessInfo.processInfo.environment["SWIFT_QUIC_DEBUG"] != nil

    init(host: String, port: UInt16, configuration: Configuration,
         queue: DispatchQueue? = nil) {
        self.host = host
        self.port = port
        self.configuration = configuration
        self.queue = queue ?? DispatchQueue(label: "swift-quic.connection")
        self.qlog = configuration.qlogPath.flatMap { QUICQLog(path: $0) }
        self.queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        timer?.cancel()
        transport?.cancel()
    }

    // MARK: - 公开 API

    func start(completion: @escaping (Result<Void, Error>) -> Void) {
        onQueue {
            guard case .idle = self.state else {
                completion(.failure(QUICError.connection("连接已启动过")))
                return
            }
            if self.configuration.congestionControl == .brutal,
               self.configuration.brutalTXRate == 0 {
                completion(.failure(QUICError.connection(
                    "cc=brutal 需要非零的 tx 速率（bit/s）")))
                return
            }
            self.state = .connecting
            self.startCompletion = completion
            self.startTime = SwiftQUICConnection.now()
            self.qlog?.event("connectivity:connection_started",
                             ["host": self.host, "port": Int(self.port)])
            self.startTransport()
        }
    }

    func openStream() -> SwiftQUICStream {
        syncOnQueue {
            let id = self.nextLocalStreamID
            self.nextLocalStreamID += 4
            let stream = QUICStreamState(id: id)
            stream.maxStreamData = self.peerMaxStreamDataForLocalStream()
            stream.recvLimit = self.localMaxStreamData
            self.streams[id] = stream
            self.qlog?.event("transport:stream_created", ["stream_id": id])
            return SwiftQUICStream(connection: self, state: stream)
        }
    }

    /// 打开一个 RFC 9221 DATAGRAM 端点。DATAGRAM 与流互不影响。
    func openDatagramTransport() -> SwiftQUICDatagramTransport {
        syncOnQueue {
            let state = QUICDatagramState()
            self.datagramStates.append(state)
            self.qlog?.event("transport:datagram_endpoint_opened", [:])
            return SwiftQUICDatagramTransport(connection: self, state: state)
        }
    }

    /// 单个 DATAGRAM 载荷上限：同时受本端 UDP 数据报大小与对端
    /// `max_datagram_frame_size` 限制。0 表示对端不支持 DATAGRAM。
    var datagramPayloadLimit: Int {
        syncOnQueue { self.datagramPayloadLimitOnQueue }
    }

    private var datagramPayloadLimitOnQueue: Int {
        guard peerMaxDatagramFrameSize > 0 else { return 0 }
        // 帧类型(1) + 长度字段(最多 8) + 载荷。
        let frameLimit = Int(min(peerMaxDatagramFrameSize, 65535)) - 9
        let packetLimit = configuration.maxDatagramSize - 100
        return max(0, min(frameLimit, packetLimit))
    }

    func close() {
        onQueue {
            self.closeWithError(.closed("本地关闭"), code: .noError,
                                application: self.connectedOnce)
        }
    }

    func statistics() -> QUICStats {
        syncOnQueue { self.stats }
    }

    // MARK: - 队列工具

    private func onQueue(_ body: @escaping () -> Void) {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            body()
        } else {
            queue.async(execute: body)
        }
    }

    private func syncOnQueue<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    private static func now() -> Double {
        Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000
    }

    private func log(_ message: String) {
        guard debug else { return }
        FileHandle.standardError.write(Data(("[swift-quic] " + message + "\n").utf8))
    }

    // MARK: - UDP transport

    private func startTransport() {
        let parameters = NWParameters.udp
        parameters.allowLocalEndpointReuse = true
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            fail(.connection("端口无效"))
            return
        }
        let connection = NWConnection(host: NWEndpoint.Host(host),
                                      port: endpointPort, using: parameters)
        transport = connection
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                guard !self.transportReady else { return }
                self.transportReady = true
                self.log("udp ready")
                self.beginHandshake()
            case .failed(let error):
                self.log("udp failed: \(error)")
                self.fail(.connection("UDP 失败：\(error)"))
            default:
                break
            }
        }
        connection.start(queue: queue)
        receiveLoop(connection)
    }

    private func receiveLoop(_ connection: NWConnection) {
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            switch self.state {
            case .closed, .closing: return
            default: break
            }
            if let data, !data.isEmpty {
                self.log("udp received \(data.count)")
                self.receiveDatagram([UInt8](data))
            }
            if let error {
                self.log("udp receive error: \(error)")
                self.fail(.connection("UDP 接收失败：\(error)"))
                return
            }
            self.receiveLoop(connection)
        }
    }

    private func sendDatagram(_ bytes: [UInt8]) {
        guard let transport, transportReady else { return }
        stats.bytesSent += bytes.count
        transport.send(content: Data(bytes), completion: .contentProcessed { _ in })
    }

    // MARK: - 握手启动

    private func beginHandshake() {
        sourceConnectionID = randomConnectionID()
        originalDestinationConnectionID = randomConnectionID()
        destinationConnectionID = originalDestinationConnectionID
        localMaxData = configuration.initialMaxData
        localMaxStreamData = configuration.initialMaxStreamData
        congestionControl = makeCongestionControl()
        cryptoStreams = Dictionary(uniqueKeysWithValues: QUICEncryptionLevel.allCases.map {
            ($0, QUICCryptoStream())
        })
        resetPacketState()
        deriveInitialKeys()
        idleDeadline = SwiftQUICConnection.now() + configuration.handshakeTimeout
        guard startTLS() else { return }
        scheduleTimer()
    }

    private func randomConnectionID() -> [UInt8] {
        [UInt8](QUICRandomBytes(8))
    }

    private func makeCongestionControl() -> QUICCongestionControl {
        switch configuration.congestionControl {
        case .newReno:
            return QUICNewRenoCongestionControl()
        case .brutal:
            // 配置用 bit/s，算法内部用字节/秒。
            return QUICBrutalCongestionControl(
                bytesPerSecond: Double(configuration.brutalTXRate) / 8)
        }
    }

    private func syncCongestionStats() {
        stats.bytesInFlight = bytesInFlight
        stats.congestionWindow = congestionControl.congestionWindow
        stats.congestionControl = congestionControl.name
        stats.pacingRate = congestionControl.pacingRate
        stats.ackRate = congestionControl.ackRate
    }

    private func resetPacketState() {
        nextPacketNumber = [.initial: 0, .handshake: 0, .application: 0]
        largestSentPacketNumber = [:]
        ackStates = [.initial: QUICAckState(), .handshake: QUICAckState(),
                     .application: QUICAckState()]
        sentPackets = [.initial: [:], .handshake: [:], .application: [:]]
        bytesInFlight = 0
        pendingLossCount = 0
        pendingLossBytes = 0
    }

    private func deriveInitialKeys() {
        initialKeys = (QUICInitialKeys.server(dcid: destinationConnectionID),
                       QUICInitialKeys.client(dcid: destinationConnectionID))
    }

    /// 客户端→服务端的 DCID：收到服务端第一个 Initial 之后必须换成服务端的 SCID。
    private var currentDestinationConnectionID: [UInt8] {
        serverConnectionID ?? destinationConnectionID
    }

    private func startTLS() -> Bool {
        var parameters = QUICTransportParameters()
        parameters.maxIdleTimeout = UInt64(configuration.idleTimeout * 1000)
        parameters.initialMaxData = configuration.initialMaxData
        parameters.initialMaxStreamDataBidiLocal = configuration.initialMaxStreamData
        parameters.initialMaxStreamDataBidiRemote = configuration.initialMaxStreamData
        parameters.initialMaxStreamDataUni = configuration.initialMaxStreamData
        parameters.initialSourceConnectionID = sourceConnectionID

        do {
            let client = try QUICTLSClient(
                serverName: configuration.serverName,
                alpn: configuration.alpn,
                insecure: configuration.insecure,
                transportParams: Data(parameters.encoded()))
            tls = client
            client.handshakeDataHandler = { [weak self] level, data in
                self?.appendHandshakeData(level: level, data: data)
            }
            client.flushHandler = {}
            client.alertHandler = { [weak self] level, alert in
                self?.log("TLS alert \(alert) at level \(level)")
            }
            client.secretsHandler = { [weak self] level, read, write, cipherID in
                self?.installSecrets(level: level, read: read, write: write,
                                     cipherID: cipherID)
            }
            try client.start()
        } catch {
            fail(.tls("\(error)"))
            return false
        }
        sendPending()
        return true
    }

    private func appendHandshakeData(level: Int, data: Data) {
        guard let encryptionLevel = QUICEncryptionLevel(rawValue: level) else { return }
        cryptoStreams[encryptionLevel]?.data.append(contentsOf: data)
    }

    private func installSecrets(level: Int, read: Data?, write: Data?,
                                cipherID: UInt16) {
        guard let encryptionLevel = QUICEncryptionLevel(rawValue: level),
              encryptionLevel == .handshake || encryptionLevel == .application else {
            return  // Initial 密钥由 QUIC 层自己从 DCID 派生
        }
        guard let suite = QUICCipherSuite.from(cipherID: cipherID) else {
            fail(.tls("未知 cipher suite 0x\(String(cipherID, radix: 16))"))
            return
        }
        stats.cipherSuite = cipherID
        var keys = encryptionLevel == .handshake ? handshakeKeys : applicationKeys
        if let read, !read.isEmpty {
            keys.read = QUICPacketProtection(secret: [UInt8](read), suite: suite)
        }
        if let write, !write.isEmpty {
            keys.write = QUICPacketProtection(secret: [UInt8](write), suite: suite)
        }
        if encryptionLevel == .handshake {
            handshakeKeys = keys
        } else {
            applicationKeys = keys
        }
    }

    // MARK: - 数据报入口

    private func receiveDatagram(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        switch state {
        case .closed, .closing: return
        default: break
        }
        stats.packetsReceived += 1
        stats.bytesReceived += bytes.count
        idleDeadline = SwiftQUICConnection.now() +
            (connectedOnce ? configuration.idleTimeout : configuration.handshakeTimeout)

        var offset = 0
        while offset < bytes.count {
            let header: QUICPacketHeader
            do {
                header = try QUICPacketCodec.parseHeader(
                    datagram: bytes, offset: offset,
                    destinationConnectionIDLength: sourceConnectionID.count)
            } catch {
                fail(.protocolViolation("\(error)"), code: .frameEncodingError)
                return
            }
            switch header.kind {
            case .versionNegotiation:
                handleVersionNegotiation(header)
                return
            case .long(.retry):
                handleRetry(header)
                return
            case .long(.zeroRTT):
                return  // 客户端不接收 0-RTT
            case .long(.initial), .long(.handshake), .short:
                break
            }

            guard header.version == QUICPacketCodec.version1 else {
                return  // 不支持的版本，丢弃
            }
            guard header.destinationConnectionID == sourceConnectionID else {
                return  // 不是发给这个连接的包
            }
            let space: QUICPacketSpace
            var keys: QUICPacketProtection?
            switch header.kind {
            case .long(.initial):
                space = .initial
                keys = initialKeys?.read
            case .long(.handshake):
                space = .handshake
                keys = handshakeKeys.read
            case .short:
                space = .application
                keys = applicationKeys.read
            default:
                return
            }
            guard let key = keys else { return }
            let largest = ackStates[space]?.largestReceived
            let decrypted: QUICDecryptedPacket?
            do {
                decrypted = try QUICPacketCodec.removeProtectionAndDecrypt(
                    header: header, keys: key, largestReceived: largest)
            } catch {
                fail(.protocolViolation("\(error)"), code: .frameEncodingError)
                return
            }
            if let decrypted {
                processPacket(decrypted, space: space)
            } else {
                log("decrypt failed pn-space=\(space) size=\(header.bytes.count)")
            }
            offset += header.bytes.count
            if case .short = header.kind { break }
        }
        sendPending()
        scheduleTimer()
    }

    private func processPacket(_ packet: QUICDecryptedPacket, space: QUICPacketSpace) {
        if space == .initial, serverConnectionID == nil,
           let source = packet.sourceConnectionID, !source.isEmpty {
            serverConnectionID = source
        }
        let isDuplicate = ackStates[space]?.ranges.contains(packet.packetNumber) ?? false
        var frames: [QUICFrame] = []
        var reader = QUICReader(packet.payload)
        do {
            while !reader.isAtEnd {
                frames.append(try QUICFrame.parse(&reader))
            }
        } catch {
            fail(.protocolViolation("\(error)"), code: .frameEncodingError)
            return
        }
        let ackEliciting = frames.contains { $0.isAckEliciting }
        if !isDuplicate {
            ackStates[space]?.record(packet.packetNumber, ackEliciting: ackEliciting)
        } else if ackEliciting {
            ackStates[space]?.pending = true
        }
        qlog?.event("transport:packet_received", [
            "packet_number": packet.packetNumber,
            "space": "\(space)",
            "size": packet.bytes.count,
            "duplicate": isDuplicate,
        ])
        guard !isDuplicate else { return }
        for frame in frames {
            handleFrame(frame, space: space)
            switch state {
            case .closed, .closing: return
            default: break
            }
        }
    }

    // MARK: - 帧处理

    private func handleFrame(_ frame: QUICFrame, space: QUICPacketSpace) {
        switch frame {
        case .padding, .ping:
            break
        case .ack(let ack):
            handleAck(ack, space: space)
        case .crypto(let offset, let data):
            handleCryptoFrame(offset: offset, data: data,
                              level: space.encryptionLevel)
        case .stream(let id, let offset, let fin, let data):
            handleStreamFrame(id: id, offset: offset, fin: fin, data: data)
        case .resetStream(let id, _, let finalSize):
            handleResetStream(id: id, finalSize: finalSize)
        case .stopSending(let id, _):
            if let stream = streams[id] { stream.sendStopped = true; sendPending() }
        case .maxData(let maximum):
            if maximum > peerMaxData {
                peerMaxData = maximum
                stats.peerMaxData = peerMaxData
                sendPending()
            }
        case .maxStreamData(let id, let maximum):
            if let stream = streams[id], maximum > stream.maxStreamData {
                stream.maxStreamData = maximum
                sendPending()
            }
        case .maxStreams(let bidirectional, let maximum):
            if bidirectional {
                peerMaxStreamsBidi = max(peerMaxStreamsBidi, maximum)
                stats.peerMaxStreamsBidi = peerMaxStreamsBidi
            }
        case .newConnectionID(let sequence, let retire, _, _):
            // 阶段 1 只用服务端在 Initial 里给的 SCID；记录但不切换。
            qlog?.event("transport:new_connection_id",
                        ["sequence": sequence, "retire_prior_to": retire])
        case .retireConnectionID, .newToken, .dataBlocked, .streamDataBlocked,
             .streamsBlocked, .pathResponse:
            break
        case .datagram(let data):
            deliverDatagram(data)
        case .pathChallenge(let data):
            pendingControlFrames.append(.pathResponse(data))
            sendPending()
        case .connectionClose(let code, let frameType, let reason):
            let message = "对端关闭（code=\(code)，frame=\(frameType.map(String.init) ?? "app")，\(reason)）"
            closeWithError(.closed(message), code: .noError, application: false,
                           sendClose: false)
        case .handshakeDone:
            discardHandshakeKeys = true
            qlog?.event("connectivity:handshake_confirmed", [:])
        }
    }

    private func handleAck(_ ack: QUICAckFrame, space: QUICPacketSpace) {
        if let sent = largestSentPacketNumber[space],
           ack.largestAcknowledged > sent {
            fail(.protocolViolation("ACK 确认了未发送的包"), code: .protocolViolation)
            return
        }
        let now = SwiftQUICConnection.now()
        var ackedBytes = 0
        var ackedPackets: [(UInt64, QUICSentPacket)] = []
        for (number, packet) in sentPackets[space] ?? [:] {
            if rfcAckContains(ack, number) {
                ackedPackets.append((number, packet))
            }
        }
        let largestAcked = ackedPackets.map { $0.0 }.max()
        if let largestAcked, let packet = sentPackets[space]?[largestAcked] {
            updateRTT(sample: now - packet.time, ackDelay: ack.ackDelay, space: space)
        }
        for (number, packet) in ackedPackets {
            sentPackets[space]?.removeValue(forKey: number)
            ackedBytes += packet.size
            bytesInFlight -= packet.size
            acknowledge(frames: packet.frames)
        }
        if !ackedPackets.isEmpty {
            congestionControl.onPacketsAcked(ackedBytes: ackedBytes,
                                             packets: ackedPackets.count, now: now)
        }
        if ackedBytes > 0 {
            ptoCount = 0
            updatePTO()
        }
        if let largestAcked {
            let threshold = largestAcked >= 3 ? largestAcked - 3 : 0
            for (number, packet) in sentPackets[space] ?? [:] where number <= threshold {
                markLost(packet, space: space)
            }
        }
        let lossDelay = lossDetectionDelay()
        for (_, packet) in sentPackets[space] ?? [:] where now - packet.time > lossDelay {
            markLost(packet, space: space)
        }
        flushCongestionLoss(now: now)
        qlog?.event("recovery:metrics_updated", [
            "space": "\(space)",
            "latest_rtt": latestRTT * 1000,
            "smoothed_rtt": smoothedRTT * 1000,
            "congestion_window": congestionControl.congestionWindow,
            "bytes_in_flight": bytesInFlight,
            "cc": congestionControl.name,
            "pacing_rate": congestionControl.pacingRate,
            "ack_rate": congestionControl.ackRate,
        ])
        stats.smoothedRTT = smoothedRTT
        stats.latestRTT = latestRTT
        syncCongestionStats()
        scheduleTimer()
    }

    private func rfcAckContains(_ ack: QUICAckFrame, _ number: UInt64) -> Bool {
        for range in ack.ranges {
            if number >= range.start && number <= range.end { return true }
            if number > range.end { return false }
        }
        return false
    }

    private func acknowledge(frames: [QUICSentFrame]) {
        for frame in frames {
            switch frame {
            case .crypto(let level, let offset, let length):
                cryptoStreams[level]?.acked.insert(offset..<(offset + UInt64(length)))
            case .stream(let id, let offset, let length, let fin):
                guard let stream = streams[id] else { continue }
                stream.acked.insert(offset..<(offset + UInt64(length)))
                trimAckedStreamData(stream)
                if fin { stream.finAcked = true }
            case .datagram:
                break  // DATAGRAM 不可靠，不记录/重传
            case .ping, .control:
                break
            }
        }
    }

    private func markLost(_ packet: QUICSentPacket, space: QUICPacketSpace) {
        guard sentPackets[space]?.removeValue(forKey: packet.number) != nil else { return }
        bytesInFlight -= packet.size
        stats.packetsLost += 1
        stats.bytesInFlight = bytesInFlight
        for frame in packet.frames {
            switch frame {
            case .crypto(let level, let offset, let length):
                if !(cryptoStreams[level]?.acked.contains(offset) ?? false) {
                    cryptoStreams[level]?.retransmit.append(offset..<(offset + UInt64(length)))
                }
            case .stream(let id, let offset, let length, let fin):
                guard let stream = streams[id] else { continue }
                if fin { stream.finSent = false }  // FIN 丢了也要重发
                if !stream.acked.contains(offset), length > 0 {
                    stream.retransmit.append(offset..<(offset + UInt64(length)))
                }
            case .control:
                flowControlDirty = true
            case .datagram:
                // 不可靠：丢包后直接丢弃，绝不重传。
                stats.datagramsDropped += 1
            case .ping:
                break
            }
        }
        pendingLossCount += 1
        pendingLossBytes += packet.size
        qlog?.event("recovery:packet_lost", [
            "packet_number": packet.number,
            "space": "\(space)",
            "trigger": "loss_detection",
        ])
    }

    private func flushCongestionLoss(now: Double) {
        guard pendingLossCount > 0 else { return }
        let count = pendingLossCount
        let bytes = pendingLossBytes
        pendingLossCount = 0
        pendingLossBytes = 0
        congestionControl.onPacketsLost(bytes: bytes, packets: count, now: now)
    }

    private func lossDetectionDelay() -> Double {
        max(latestRTT, smoothedRTT) * 9 / 8
    }

    private func updateRTT(sample: Double, ackDelay: UInt64, space: QUICPacketSpace) {
        latestRTT = sample
        let previousMinRTT = minRTT
        minRTT = min(minRTT, sample)
        var adjusted = sample
        if space == .application {
            let exponent = Double(peerTransportParameters?.ackDelayExponent ?? 3)
            let delay = Double(ackDelay) * pow(2, exponent) / 1_000_000
            adjusted = sample - min(delay, maxAckDelay)
        }
        if adjusted < minRTT {
            adjusted = sample
        }
        if previousMinRTT.isInfinite {
            smoothedRTT = adjusted
            rttVariance = adjusted / 2
        } else {
            rttVariance = 0.75 * rttVariance + 0.25 * abs(smoothedRTT - adjusted)
            smoothedRTT = 0.875 * smoothedRTT + 0.125 * adjusted
        }
        congestionControl.onRTTUpdate(smoothedRTT: smoothedRTT)
        updatePTO()
    }

    private func updatePTO() {
        let base = smoothedRTT + max(4 * rttVariance, 0.001)
        ptoDuration = base * pow(2, Double(ptoCount)) + maxAckDelay
        stats.smoothedRTT = smoothedRTT
        stats.latestRTT = latestRTT
    }

    // MARK: - CRYPTO

    private func handleCryptoFrame(offset: UInt64, data: [UInt8],
                                   level: QUICEncryptionLevel) {
        var next = cryptoReceivedNext[level] ?? 0
        var queue = cryptoReceivedPending[level] ?? []
        var payload = data
        var start = offset
        if start < next {
            let skip = Int(next - start)
            if skip >= payload.count { return }
            payload = Array(payload.dropFirst(skip))
            start = next
        }
        if start > next {
            if queue.reduce(0, { $0 + $1.1.count }) + payload.count > 64 * 1024 {
                fail(.protocolViolation("CRYPTO 缓冲超过 64KB"), code: .cryptoBufferExceeded)
                return
            }
            queue.append((start, payload))
            queue.sort { $0.0 < $1.0 }
            cryptoReceivedPending[level] = queue
            return
        }

        var ready: [(UInt64, [UInt8])] = [(next, payload)]
        next += UInt64(payload.count)
        var progressed = true
        while progressed {
            progressed = false
            var remaining: [(UInt64, [UInt8])] = []
            for (segmentOffset, segment) in queue {
                let segmentEnd = segmentOffset + UInt64(segment.count)
                if segmentOffset > next {
                    remaining.append((segmentOffset, segment))
                } else if segmentEnd > next {
                    let skip = Int(next - segmentOffset)
                    let trimmed = Array(segment.dropFirst(skip))
                    ready.append((next, trimmed))
                    next += UInt64(trimmed.count)
                    progressed = true
                } else {
                    progressed = true
                }
            }
            queue = remaining
        }
        cryptoReceivedPending[level] = queue
        cryptoReceivedNext[level] = next
        guard let tls else { return }
        do {
            for chunk in ready {
                try tls.provideHandshakeData(Data(chunk.1), level: level.rawValue)
            }
        } catch {
            fail(.tls("\(error)"))
            return
        }
        if tls.isHandshakeComplete {
            finishHandshakeIfNeeded()
        }
    }

    private func finishHandshakeIfNeeded() {
        guard !connectedOnce, case .connecting = state else { return }
        guard let tls else { return }
        let parameters: QUICPeerTransportParameters
        let rawTransportParameters = [UInt8](tls.peerTransportParams)
        log("peer transport params: " + rawTransportParameters.map {
            String(format: "%02x", $0)
        }.joined())
        do {
            parameters = try QUICPeerTransportParameters.parse(rawTransportParameters)
            try validatePeerTransportParameters(parameters)
        } catch {
            fail(.protocolViolation("\(error)"), code: .transportParameterError)
            return
        }
        peerTransportParameters = parameters
        peerMaxData = parameters.initialMaxData
        peerMaxStreamsBidi = parameters.initialMaxStreamsBidi
        peerMaxDatagramFrameSize = parameters.maxDatagramFrameSize
        maxAckDelay = Double(parameters.maxAckDelay) / 1000
        stats.peerMaxData = peerMaxData
        stats.peerMaxStreamsBidi = peerMaxStreamsBidi
        stats.negotiatedALPN = tls.negotiatedALPN
        stats.cipherSuite = tls.cipherID
        syncCongestionStats()
        connectedOnce = true
        stats.handshakeDuration = SwiftQUICConnection.now() - startTime
        state = .connected
        discardInitialKeys = true
        idleDeadline = SwiftQUICConnection.now() + configuration.idleTimeout
        for stream in streams.values {
            stream.maxStreamData = peerMaxStreamDataForLocalStream()
        }
        qlog?.event("connectivity:handshake_completed", [
            "duration_ms": stats.handshakeDuration * 1000,
            "alpn": stats.negotiatedALPN,
            "cipher": stats.cipherSuite,
        ])
        let completion = startCompletion
        startCompletion = nil
        completion?(.success(()))
        onStateChange?(.connected)
        sendPending()
    }

    private func validatePeerTransportParameters(
        _ parameters: QUICPeerTransportParameters) throws {
        guard let initialSource = parameters.initialSourceConnectionID,
              let serverConnectionID else {
            throw QUICError.protocolViolation("服务端缺少 initial_source_connection_id")
        }
        guard initialSource == serverConnectionID else {
            throw QUICError.protocolViolation("initial_source_connection_id 与服务端 SCID 不一致")
        }
        guard let original = parameters.originalDestinationConnectionID else {
            throw QUICError.protocolViolation("服务端缺少 original_destination_connection_id")
        }
        guard original == originalDestinationConnectionID else {
            throw QUICError.protocolViolation("original_destination_connection_id 不一致")
        }
        if let retryDestinationConnectionID {
            guard parameters.retrySourceConnectionID == retryDestinationConnectionID else {
                throw QUICError.protocolViolation("retry_source_connection_id 不一致")
            }
        } else if parameters.retrySourceConnectionID != nil {
            throw QUICError.protocolViolation("未发生 Retry 却收到 retry_source_connection_id")
        }
    }

    // MARK: - 流

    private func handleStreamFrame(id: UInt64, offset: UInt64, fin: Bool,
                                   data: [UInt8]) {
        guard id % 4 == 0 else {
            // 阶段 1 只支持客户端发起的双向流。服务端主动开流时忽略数据，
            // 但按连接级流控记入接收量。
            if id % 4 == 2 {
                accountIgnoredStreamData(length: UInt64(data.count))
            }
            return
        }
        guard let stream = streams[id] else {
            accountIgnoredStreamData(length: UInt64(data.count))
            return
        }
        let end = offset + UInt64(data.count)
        guard end >= offset else {
            fail(.protocolViolation("STREAM 偏移溢出"), code: .frameEncodingError)
            return
        }
        if let finalSize = stream.receiveBuffer.finOffset, end > finalSize {
            fail(.protocolViolation("FIN 之后仍有流数据"), code: .finalSizeError)
            return
        }
        guard end <= stream.recvLimit else {
            fail(.protocolViolation("流数据超过接收窗口"), code: .flowControlError)
            return
        }
        if end > stream.maxReceivedOffset {
            receivedDataTotal += end - stream.maxReceivedOffset
            stream.maxReceivedOffset = end
            if receivedDataTotal > localMaxData {
                fail(.protocolViolation("连接级接收流控超限"), code: .flowControlError)
                return
            }
        }
        if fin {
            if let existing = stream.receiveBuffer.finOffset, existing != end {
                fail(.protocolViolation("FIN 的 final size 不一致"), code: .finalSizeError)
                return
            }
            stream.receiveBuffer.finish(offset: end)
        }
        stream.receiveBuffer.insert(offset: offset, bytes: data)
        deliverStreamData(stream)
        maybeUpdateFlowControl(stream: stream)
    }

    private func accountIgnoredStreamData(length: UInt64) {
        receivedDataTotal += length
        if receivedDataTotal > localMaxData {
            fail(.protocolViolation("连接级接收流控超限"), code: .flowControlError)
        }
    }

    private func handleResetStream(id: UInt64, finalSize: UInt64) {
        guard let stream = streams[id] else { return }
        stream.failure = QUICError.closed("对端重置了流（final size \(finalSize)）")
        deliverStreamData(stream)
    }

    private func deliverStreamData(_ stream: QUICStreamState) {
        guard let pending = stream.pendingReceive else { return }
        if let failure = stream.failure {
            stream.pendingReceive = nil
            pending.completion(nil, false, failure)
            stream.onFailure?(failure)
            return
        }
        let chunk = stream.receiveBuffer.read(maximumLength: pending.maximumLength)
        if !chunk.isEmpty {
            stream.pendingReceive = nil
            pending.completion(chunk, false, nil)
            maybeUpdateFlowControl(stream: stream)
            return
        }
        if stream.receiveBuffer.isFinished {
            stream.pendingReceive = nil
            pending.completion(nil, true, nil)
        }
    }

    private func maybeUpdateFlowControl(stream: QUICStreamState) {
        let consumed = stream.receiveBuffer.readOffset
        let window = max(configuration.initialMaxStreamData, 1)
        if consumed + window / 2 > stream.recvLimit {
            stream.recvLimit += window
            pendingControlFrames.append(.maxStreamData(streamID: stream.id,
                                                       maximum: stream.recvLimit))
        }
        if receivedDataTotal + localMaxData / 2 > localMaxData {
            localMaxData += configuration.initialMaxData
            pendingControlFrames.append(.maxData(localMaxData))
        }
        if !pendingControlFrames.isEmpty {
            sendPending()
        }
    }

    private func trimAckedStreamData(_ stream: QUICStreamState) {
        let contiguous = stream.acked.nextMissing(from: stream.sendBaseOffset)
        guard contiguous > stream.sendBaseOffset else { return }
        let drop = Int(contiguous - stream.sendBaseOffset)
        guard drop <= stream.sendData.count else { return }
        stream.sendData.removeFirst(drop)
        stream.sendBaseOffset = contiguous
    }

    private func peerMaxStreamDataForLocalStream() -> UInt64 {
        peerTransportParameters?.initialMaxStreamDataBidiRemote ?? 0
    }

    func streamSend(stream: QUICStreamState, data: Data,
                    completion: @escaping (Error?) -> Void) {
        if let failure = stream.failure {
            completion(failure)
            return
        }
        if stream.cancelled || stream.finQueued {
            completion(QUICError.closed("流已关闭写侧"))
            return
        }
        stream.sendData.append(contentsOf: data)
        completion(nil)
        sendPending()
    }

    func streamReceive(stream: QUICStreamState, maximumLength: Int,
                       completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure = stream.failure {
            completion(nil, false, failure)
            return
        }
        if !stream.receiveBuffer.isEmpty {
            let chunk = stream.receiveBuffer.read(maximumLength: max(1, maximumLength))
            if !chunk.isEmpty {
                completion(chunk, false, nil)
                maybeUpdateFlowControl(stream: stream)
                return
            }
        }
        if stream.receiveBuffer.isFinished {
            completion(nil, true, nil)
            return
        }
        stream.pendingReceive = QUICStreamState.PendingReceive(
            completion: completion, maximumLength: max(1, maximumLength))
    }

    func streamFinishSend(stream: QUICStreamState) {
        stream.finQueued = true
        sendPending()
    }

    func streamCancel(stream: QUICStreamState) {
        guard !stream.cancelled else { return }
        stream.cancelled = true
        let error = QUICError.closed("流已取消")
        stream.failure = error
        if !stream.finSent {
            pendingControlFrames.append(.resetStream(streamID: stream.id,
                                                     applicationError: 0,
                                                     finalSize: stream.sentOffset))
            pendingControlFrames.append(.stopSending(streamID: stream.id,
                                                     applicationError: 0))
        }
        if let pending = stream.pendingReceive {
            stream.pendingReceive = nil
            pending.completion(nil, false, error)
        }
        stream.onFailure?(error)
        sendPending()
    }

    // MARK: - DATAGRAM

    func datagramSend(state: QUICDatagramState, data: Data,
                      completion: @escaping (Error?) -> Void) {
        if state.closed {
            completion(QUICError.closed("DATAGRAM 端点已关闭"))
            return
        }
        guard connectedOnce else {
            completion(QUICError.connection("握手完成前不发送 DATAGRAM"))
            return
        }
        let limit = datagramPayloadLimitOnQueue
        guard limit > 0 else {
            completion(QUICError.connection("对端没有启用 DATAGRAM（max_datagram_frame_size=0）"))
            return
        }
        guard !data.isEmpty, data.count <= limit else {
            completion(QUICError.connection(
                "DATAGRAM 载荷 \(data.count) 字节，超过上限 \(limit)"))
            return
        }
        pendingDatagrams.append([UInt8](data))
        completion(nil)
        sendPending()
    }

    func datagramReceive(state: QUICDatagramState,
                         completion: @escaping (Data?, Error?) -> Void) {
        if state.closed {
            completion(nil, QUICError.closed("DATAGRAM 端点已关闭"))
            return
        }
        if !state.queued.isEmpty {
            completion(state.queued.removeFirst(), nil)
            return
        }
        guard state.pendingReceive == nil else {
            completion(nil, QUICError.connection("DATAGRAM receive 已经有一个在途"))
            return
        }
        state.pendingReceive = completion
    }

    func datagramClose(state: QUICDatagramState) {
        state.closed = true
        if let pending = state.pendingReceive {
            state.pendingReceive = nil
            pending(nil, QUICError.closed("DATAGRAM 端点已关闭"))
        }
        state.queued.removeAll()
        datagramStates.removeAll { $0 === state }
    }

    private func deliverDatagram(_ data: [UInt8]) {
        stats.datagramsReceived += 1
        qlog?.event("transport:datagram_received", ["size": data.count])
        let payload = Data(data)
        for state in datagramStates where !state.closed {
            if let pending = state.pendingReceive {
                state.pendingReceive = nil
                pending(payload, nil)
                return
            }
        }
        // 没有等待者时缓存最近的数据报；旧数据在拥塞时先丢弃。
        for state in datagramStates where !state.closed {
            state.queued.append(payload)
            if state.queued.count > 64 {
                state.queued.removeFirst()
                stats.datagramsDropped += 1
            }
            return
        }
    }

    private func failDatagramStates(_ error: Error) {
        pendingDatagrams.removeAll()
        for state in datagramStates {
            state.closed = true
            if let pending = state.pendingReceive {
                state.pendingReceive = nil
                pending(nil, error)
            }
        }
        datagramStates.removeAll()
    }

    // MARK: - 发送

    private func sendPending() {
        switch state {
        case .closed, .closing: return
        default: break
        }
        sendInitialIfNeeded()
        sendHandshakeIfNeeded()
        if connectedOnce {
            sendApplicationIfNeeded()
        } else {
            sendAckOnlyIfNeeded(space: .application)
        }
    }

    private func sendInitialIfNeeded() {
        guard let initialKeys else { return }
        let space = QUICPacketSpace.initial
        if discardInitialKeys {
            guard let stream = cryptoStreams[.initial] else {
                self.initialKeys = nil
                return
            }
            let hasCrypto = nextCryptoChunkPeek(stream: stream)
            if !hasCrypto && ackStates[space]?.pending != true {
                self.initialKeys = nil
                sentPackets[.initial] = [:]
                ackStates[.initial] = QUICAckState()
                cryptoStreams[.initial] = nil
                return
            }
        }
        guard let stream = cryptoStreams[.initial] else { return }
        while true {
            var writer = QUICWriter()
            var ackEliciting = false
            if let ack = ackStates[space]?.frameForSending() {
                QUICFrame.ack(ack).append(to: &writer)
            }
            var sentFrames: [QUICSentFrame] = []
            if let crypto = nextCryptoChunk(stream: stream, maxBytes: 900) {
                QUICFrame.crypto(offset: crypto.offset, data: crypto.data)
                    .append(to: &writer)
                sentFrames.append(.crypto(level: .initial, offset: crypto.offset,
                                          length: crypto.data.count))
                ackEliciting = true
            }
            if writer.count == 0 { break }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildLong(
                type: .initial, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: token,
                packetNumber: number, frames: writer.bytes, keys: initialKeys.write,
                padTo: configuration.maxDatagramSize)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: ackEliciting)
            if sentFrames.isEmpty { break }
        }
        if discardInitialKeys {
            self.initialKeys = nil
            sentPackets[.initial] = [:]
            ackStates[.initial] = QUICAckState()
            cryptoStreams[.initial] = nil
        }
    }

    private func sendHandshakeIfNeeded() {
        if discardHandshakeKeys {
            handshakeKeys = QUICKeySet()
            sentPackets[.handshake] = [:]
            ackStates[.handshake] = QUICAckState()
            cryptoStreams[.handshake] = nil
            return
        }
        guard let write = handshakeKeys.write,
              let stream = cryptoStreams[.handshake] else { return }
        let space = QUICPacketSpace.handshake
        while true {
            var writer = QUICWriter()
            var sentFrames: [QUICSentFrame] = []
            var ackEliciting = false
            if let ack = ackStates[space]?.frameForSending() {
                QUICFrame.ack(ack).append(to: &writer)
            }
            if let crypto = nextCryptoChunk(stream: stream, maxBytes: 1000) {
                QUICFrame.crypto(offset: crypto.offset, data: crypto.data)
                    .append(to: &writer)
                sentFrames.append(.crypto(level: .handshake, offset: crypto.offset,
                                          length: crypto.data.count))
                ackEliciting = true
            }
            if writer.count == 0 { break }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildLong(
                type: .handshake, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: [],
                packetNumber: number, frames: writer.bytes, keys: write)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: ackEliciting)
            if sentFrames.isEmpty { break }
        }
    }

    private func sendApplicationIfNeeded() {
        guard let write = applicationKeys.write else { return }
        let space = QUICPacketSpace.application
        let destination = serverConnectionID ?? destinationConnectionID
        let payloadLimit = max(configuration.maxDatagramSize - 80, 200)
        while true {
            let now = SwiftQUICConnection.now()
            var writer = QUICWriter()
            var sentFrames: [QUICSentFrame] = []
            var ackEliciting = false
            if let ack = ackStates[space]?.frameForSending() {
                QUICFrame.ack(ack).append(to: &writer)
            }
            // Brutal 的 pacing 还没到预算时只允许把 ACK 发出去；
            // 不能提前消费流数据，否则 nextStreamChunk 已推进 offset 却发不出去。
            let pacingGate = congestionControl.nextSendTime(now: now)
            let paced = pacingGate > now
            sendBlockedByPacing = paced
            let window = congestionControl.congestionWindow
            if !paced {
                while let frame = takePendingControlFrame() {
                    frame.append(to: &writer)
                    sentFrames.append(.control)
                    ackEliciting = true
                }
                while let datagram = pendingDatagrams.first {
                    let frameSize = 1 + QUICVarint.length(UInt64(datagram.count))
                        + datagram.count
                    if writer.count + frameSize > payloadLimit { break }
                    if bytesInFlight > 0,
                       bytesInFlight + writer.count + frameSize > window,
                       !sentFrames.isEmpty {
                        break
                    }
                    pendingDatagrams.removeFirst()
                    QUICFrame.datagram(datagram).append(to: &writer)
                    sentFrames.append(.datagram(datagram.count))
                    ackEliciting = true
                    stats.datagramsSent += 1
                }
                while writer.count < payloadLimit {
                    if bytesInFlight > 0,
                       bytesInFlight + writer.count + 100 > window,
                       !sentFrames.isEmpty {
                        break
                    }
                    guard let chunk = nextStreamChunk(
                        maxBytes: payloadLimit - writer.count) else {
                        break
                    }
                    QUICFrame.stream(streamID: chunk.streamID, offset: chunk.offset,
                                     fin: chunk.fin, data: chunk.data)
                        .append(to: &writer)
                    sentFrames.append(.stream(id: chunk.streamID, offset: chunk.offset,
                                              length: chunk.data.count, fin: chunk.fin))
                    ackEliciting = true
                }
            }
            if writer.count == 0 {
                if paced { scheduleTimer() }
                break
            }
            let number = nextPacketNumber[space] ?? 0
            nextPacketNumber[space] = number + 1
            let bytes = QUICPacketCodec.buildShort(
                destinationConnectionID: destination, packetNumber: number,
                frames: writer.bytes, keys: write)
            recordAndSend(packet: bytes, space: space, number: number,
                          frames: sentFrames, ackEliciting: ackEliciting)
            if sentFrames.isEmpty {
                // 只有 ACK 的包不携带流数据；如果 pacing 正在限流，必须显式
                // 安排下一次唤醒，否则剩下的流数据会一直不发。
                if paced { scheduleTimer() }
                break
            }
            if bytesInFlight >= congestionControl.congestionWindow { break }
        }
    }

    private func sendAckOnlyIfNeeded(space: QUICPacketSpace) {
        guard space == .application, let write = applicationKeys.write,
              let ack = ackStates[space]?.frameForSending() else { return }
        var writer = QUICWriter()
        QUICFrame.ack(ack).append(to: &writer)
        let number = nextPacketNumber[space] ?? 0
        nextPacketNumber[space] = number + 1
        let bytes = QUICPacketCodec.buildShort(
            destinationConnectionID: serverConnectionID ?? destinationConnectionID,
            packetNumber: number, frames: writer.bytes, keys: write)
        sendDatagram(bytes)
        stats.packetsSent += 1
        qlog?.event("transport:packet_sent", [
            "packet_number": number, "space": "\(space)",
            "size": bytes.count, "ack_eliciting": false, "frames": ["ack"],
        ])
    }

    private func recordAndSend(packet: [UInt8], space: QUICPacketSpace, number: UInt64,
                               frames: [QUICSentFrame], ackEliciting: Bool) {
        sendDatagram(packet)
        stats.packetsSent += 1
        if space == .application {
            congestionControl.onPacketSent(bytes: packet.count,
                                           now: SwiftQUICConnection.now())
        }
        largestSentPacketNumber[space] = max(largestSentPacketNumber[space] ?? 0, number)
        if ackEliciting {
            sentPackets[space]?[number] = QUICSentPacket(number: number,
                                                         time: SwiftQUICConnection.now(),
                                                         size: packet.count,
                                                         frames: frames)
            bytesInFlight += packet.count
            stats.bytesInFlight = bytesInFlight
            updatePTO()
            syncCongestionStats()
            scheduleTimer()
        }
        qlog?.event("transport:packet_sent", [
            "packet_number": number,
            "space": "\(space)",
            "size": packet.count,
            "ack_eliciting": ackEliciting,
            "frames": frames.map { $0.description },
        ])
    }

    private func takePendingControlFrame() -> QUICFrame? {
        if !pendingControlFrames.isEmpty {
            return pendingControlFrames.removeFirst()
        }
        if flowControlDirty {
            flowControlDirty = false
            return .maxData(localMaxData)
        }
        return nil
    }


    private struct StreamChunk {
        let streamID: UInt64
        let offset: UInt64
        let data: [UInt8]
        let fin: Bool
    }

    private func nextStreamChunk(maxBytes: Int) -> StreamChunk? {
        guard maxBytes > 12 else { return nil }
        let connectionSent = streams.values.reduce(UInt64(0)) { $0 + $1.sentOffset }
        for id in streams.keys.sorted() {
            guard let stream = streams[id], !stream.cancelled, !stream.sendStopped else {
                continue
            }
            if let chunk = retransmitStreamChunk(stream: stream, maxBytes: maxBytes) {
                return chunk
            }
            if stream.finQueued && !stream.finSent && stream.sentOffset == stream.sendEndOffset {
                stream.finSent = true
                return StreamChunk(streamID: id, offset: stream.sentOffset,
                                   data: [], fin: true)
            }
            guard stream.sentOffset < stream.sendEndOffset else { continue }
            let streamRoom = stream.maxStreamData > stream.sentOffset
                ? stream.maxStreamData - stream.sentOffset : 0
            let connectionRoom = peerMaxData > connectionSent
                ? peerMaxData - connectionSent : 0
            let allowed = min(streamRoom, connectionRoom, UInt64(maxBytes))
            guard allowed > 0 else {
                if streamRoom == 0 {
                    pendingControlFrames.append(.streamDataBlocked(
                        streamID: id, maximum: stream.maxStreamData))
                }
                continue
            }
            let available = stream.sendEndOffset - stream.sentOffset
            let count = Int(min(allowed, available))
            let offset = stream.sentOffset
            let index = Int(offset - stream.sendBaseOffset)
            guard index >= 0, index + count <= stream.sendData.count else { continue }
            let data = Array(stream.sendData[index..<index + count])
            stream.sentOffset += UInt64(count)
            var fin = false
            if stream.finQueued && stream.sentOffset == stream.sendEndOffset && !stream.finSent {
                stream.finSent = true
                fin = true
            }
            return StreamChunk(streamID: id, offset: offset, data: data, fin: fin)
        }
        return nil
    }

    private func retransmitStreamChunk(stream: QUICStreamState,
                                       maxBytes: Int) -> StreamChunk? {
        while let range = stream.retransmit.first {
            var start = range.lowerBound
            let end = range.upperBound
            while start < end && stream.acked.contains(start) { start += 1 }
            if start >= end {
                stream.retransmit.removeFirst()
                continue
            }
            var cursor = start
            while cursor < end, !stream.acked.contains(cursor),
                  cursor - start < UInt64(maxBytes) {
                cursor += 1
            }
            if cursor == start {
                stream.retransmit.removeFirst()
                continue
            }
            if cursor >= end {
                stream.retransmit.removeFirst()
            } else {
                stream.retransmit[0] = cursor..<end
            }
            let index = Int(start - stream.sendBaseOffset)
            let count = Int(cursor - start)
            guard index >= 0, index + count <= stream.sendData.count else { continue }
            var fin = false
            if stream.finQueued && cursor == stream.sendEndOffset && !stream.finSent {
                stream.finSent = true
                fin = true
            }
            return StreamChunk(streamID: stream.id, offset: start,
                               data: Array(stream.sendData[index..<index + count]),
                               fin: fin)
        }
        return nil
    }

    private func nextCryptoChunk(stream: QUICCryptoStream,
                                 maxBytes: Int) -> (offset: UInt64, data: [UInt8])? {
        while let range = stream.retransmit.first {
            var start = range.lowerBound
            let end = range.upperBound
            while start < end && stream.acked.contains(start) { start += 1 }
            if start >= end {
                stream.retransmit.removeFirst()
                continue
            }
            var cursor = start
            while cursor < end, cursor - start < UInt64(maxBytes) { cursor += 1 }
            if cursor >= end {
                stream.retransmit.removeFirst()
            } else {
                stream.retransmit[0] = cursor..<end
            }
            let index = Int(start)
            let count = Int(cursor - start)
            guard index >= 0, index + count <= stream.data.count else { continue }
            return (start, Array(stream.data[index..<index + count]))
        }
        guard stream.sentOffset < stream.data.count else { return nil }
        let index = stream.sentOffset
        let count = min(maxBytes, stream.data.count - index)
        stream.sentOffset += count
        return (UInt64(index), Array(stream.data[index..<index + count]))
    }

    private func nextCryptoChunkPeek(stream: QUICCryptoStream) -> Bool {
        stream.sentOffset < stream.data.count || !stream.retransmit.isEmpty
    }

    // MARK: - 定时器

    private func scheduleTimer() {
        let now = SwiftQUICConnection.now()
        var deadline = idleDeadline
        for space in QUICPacketSpace.allCases {
            for (_, packet) in sentPackets[space] ?? [:] {
                deadline = min(deadline, packet.time + lossDetectionDelay())
                deadline = min(deadline, packet.time + ptoDuration)
            }
        }
        let pacingDeadline = congestionControl.nextSendTime(now: now)
        if pacingDeadline > now {
            deadline = min(deadline, pacingDeadline)
        }
        // pacing 预算可能在两次取时间之间补齐：上次发送只被 pacing 挡住时，
        // 显式按放行时间（或立即）唤醒，否则会一直睡到 idle 超时。
        if sendBlockedByPacing {
            deadline = min(deadline, max(pacingDeadline, now + 0.001))
        }
        guard deadline.isFinite else {
            timer?.cancel()
            timer = nil
            return
        }
        let delay = max(deadline - now, 0.001)
        timer?.cancel()
        let newTimer = DispatchSource.makeTimerSource(queue: queue)
        newTimer.schedule(deadline: .now() + delay)
        newTimer.setEventHandler { [weak self] in
            self?.handleTimer()
        }
        newTimer.resume()
        timer = newTimer
    }

    private func handleTimer() {
        let now = SwiftQUICConnection.now()
        if now >= idleDeadline {
            let error = connectedOnce ? QUICError.closed("空闲超时") : QUICError.timeout
            closeWithError(error, code: .noError, application: connectedOnce)
            return
        }
        // 时间阈值丢包由 ACK 驱动（handleAck）。没有 ACK 时只走 PTO，
        // 避免把“对端还没回 ACK”误判成丢包。
        for space in QUICPacketSpace.allCases {
            var ptoDeadline = Double.infinity
            for (_, packet) in sentPackets[space] ?? [:] {
                ptoDeadline = min(ptoDeadline, packet.time + ptoDuration)
            }
            let inFlight = !(sentPackets[space]?.isEmpty ?? true)
            if inFlight, now >= ptoDeadline {
                handlePTO(space: space)
            }
        }
        sendPending()
        scheduleTimer()
    }

    private func handlePTO(space: QUICPacketSpace) {
        ptoCount += 1
        stats.ptoCount = ptoCount
        updatePTO()
        let probes = Array((sentPackets[space] ?? [:]).values)
        for packet in probes {
            markLost(packet, space: space)
        }
        flushCongestionLoss(now: SwiftQUICConnection.now())
        congestionControl.onPTO(now: SwiftQUICConnection.now())
        qlog?.event("recovery:loss_timer_expired", [
            "space": "\(space)", "pto_count": ptoCount,
        ])
        if probes.isEmpty, connectedOnce {
            pendingControlFrames.append(.ping)
        }
    }

    // MARK: - Retry / 版本协商

    private func handleRetry(_ header: QUICPacketHeader) {
        guard !retried, token.isEmpty, serverConnectionID == nil else { return }
        let bytes = header.bytes
        guard bytes.count >= 16 else { return }
        var pseudoPacket: [UInt8] = [UInt8(originalDestinationConnectionID.count)]
        pseudoPacket.append(contentsOf: originalDestinationConnectionID)
        pseudoPacket.append(contentsOf: bytes[0..<(bytes.count - 16)])
        guard let expected = QUICInitialKeys.retryIntegrityTag(pseudoPacket: pseudoPacket),
              Array(bytes[(bytes.count - 16)...]) == expected else {
            qlog?.event("transport:packet_dropped", ["reason": "retry_integrity"])
            return
        }
        retried = true
        token = header.token
        retryDestinationConnectionID = header.sourceConnectionID
        destinationConnectionID = header.sourceConnectionID
        qlog?.event("connectivity:connection_retry", [
            "token_length": token.count,
            "new_dcid": destinationConnectionID.map { String(format: "%02x", $0) }.joined(),
        ])
        // Retry 后必须换新 Initial 密钥并重发 ClientHello；重建 TLS 状态最干净。
        resetPacketState()
        cryptoStreams = Dictionary(uniqueKeysWithValues: QUICEncryptionLevel.allCases.map {
            ($0, QUICCryptoStream())
        })
        cryptoReceivedNext.removeAll()
        cryptoReceivedPending.removeAll()
        serverConnectionID = nil
        handshakeKeys = QUICKeySet()
        applicationKeys = QUICKeySet()
        discardInitialKeys = false
        tls = nil
        deriveInitialKeys()
        _ = startTLS()
    }

    private func handleVersionNegotiation(_ header: QUICPacketHeader) {
        guard !versionNegotiated else { return }
        versionNegotiated = true
        let versions = QUICPacketCodec.offeredVersions(from: header)
        guard versions.contains(QUICPacketCodec.version1) else {
            fail(.connection("服务端不支持 QUIC v1（可选版本：\(versions)）"))
            return
        }
        destinationConnectionID = randomConnectionID()
        originalDestinationConnectionID = destinationConnectionID
        resetPacketState()
        cryptoStreams = Dictionary(uniqueKeysWithValues: QUICEncryptionLevel.allCases.map {
            ($0, QUICCryptoStream())
        })
        cryptoReceivedNext.removeAll()
        cryptoReceivedPending.removeAll()
        handshakeKeys = QUICKeySet()
        applicationKeys = QUICKeySet()
        serverConnectionID = nil
        tls = nil
        deriveInitialKeys()
        _ = startTLS()
    }

    // MARK: - 关闭

    private func fail(_ error: QUICError, code: QUICTransportError = .internalError) {
        closeWithError(error, code: code, application: false)
    }

    private func closeWithError(_ error: QUICError, code: QUICTransportError,
                                application: Bool, sendClose: Bool = true) {
        switch state {
        case .closed, .closing: return
        default: break
        }
        log("close: \(error)")
        state = .closing
        qlog?.event("connectivity:connection_closed", [
            "reason": "\(error)", "code": code.rawValue,
        ])
        if sendClose {
            sendConnectionClose(error: error, code: code, application: application)
        }
        state = .closed
        timer?.cancel()
        timer = nil
        let pending = startCompletion
        startCompletion = nil
        pending?(.failure(error))
        for stream in streams.values {
            stream.failure = error
            if let pendingReceive = stream.pendingReceive {
                stream.pendingReceive = nil
                pendingReceive.completion(nil, false, error)
            }
            stream.onFailure?(error)
        }
        failDatagramStates(error)
        transport?.cancel()
        transport = nil
        onStateChange?(.closed)
    }

    private func sendConnectionClose(error: QUICError, code: QUICTransportError,
                                     application: Bool) {
        let frame: QUICFrame = .connectionClose(errorCode: code.rawValue,
                                                frameType: application ? nil : 0,
                                                reason: error.description)
        var writer = QUICWriter()
        frame.append(to: &writer)
        if let write = applicationKeys.write {
            let number = nextPacketNumber[.application] ?? 0
            let bytes = QUICPacketCodec.buildShort(
                destinationConnectionID: serverConnectionID ?? destinationConnectionID,
                packetNumber: number, frames: writer.bytes, keys: write)
            sendDatagram(bytes)
        } else if let write = handshakeKeys.write {
            let number = nextPacketNumber[.handshake] ?? 0
            let bytes = QUICPacketCodec.buildLong(
                type: .handshake, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: [],
                packetNumber: number, frames: writer.bytes, keys: write)
            sendDatagram(bytes)
        } else if let initialKeys {
            let number = nextPacketNumber[.initial] ?? 0
            let bytes = QUICPacketCodec.buildLong(
                type: .initial, destinationConnectionID: currentDestinationConnectionID,
                sourceConnectionID: sourceConnectionID, token: token,
                packetNumber: number, frames: writer.bytes, keys: initialKeys.write,
                padTo: configuration.maxDatagramSize)
            sendDatagram(bytes)
        }
    }
}

// MARK: - 内部状态类型

final class QUICCryptoStream {
    var data: [UInt8] = []
    var sentOffset: Int = 0
    var acked = QUICRangeSet()
    var retransmit: [Range<UInt64>] = []
}

final class QUICAckState {
    var ranges = QUICRangeSet()
    var largestReceived: UInt64?
    var pending = false

    func record(_ packetNumber: UInt64, ackEliciting: Bool) {
        ranges.insert(packetNumber..<(packetNumber + 1))
        largestReceived = max(largestReceived ?? 0, packetNumber)
        if ackEliciting { pending = true }
    }

    func frameForSending() -> QUICAckFrame? {
        guard pending, let largest = largestReceived else { return nil }
        pending = false
        return QUICAckFrame(largestAcknowledged: largest, ackDelay: 0,
                            ranges: ranges.descendingInclusive)
    }
}

enum QUICSentFrame {
    case crypto(level: QUICEncryptionLevel, offset: UInt64, length: Int)
    case stream(id: UInt64, offset: UInt64, length: Int, fin: Bool)
    case datagram(Int)
    case ping
    case control

    var description: String {
        switch self {
        case .crypto(let level, let offset, let length):
            return "crypto(\(level),\(offset),\(length))"
        case .stream(let id, let offset, let length, let fin):
            return "stream(\(id),\(offset),\(length),\(fin))"
        case .datagram(let length):
            return "datagram(\(length))"
        case .ping: return "ping"
        case .control: return "control"
        }
    }
}

struct QUICSentPacket {
    let number: UInt64
    let time: Double
    let size: Int
    let frames: [QUICSentFrame]
}

/// 按 offset 重组的接收缓冲（QUIC 数据可能乱序到达）。
struct QUICReceiveBuffer {
    private(set) var readOffset: UInt64 = 0
    private var segments: [(offset: UInt64, bytes: [UInt8])] = []
    private(set) var finOffset: UInt64?

    var isEmpty: Bool {
        guard let first = segments.first else { return true }
        return first.offset != readOffset
    }

    var isFinished: Bool { finOffset == readOffset }

    mutating func insert(offset: UInt64, bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        var start = offset
        var payload = bytes
        if start < readOffset {
            let skip = Int(readOffset - start)
            if skip >= payload.count { return }
            payload = Array(payload.dropFirst(skip))
            start = readOffset
        }
        var result: [(offset: UInt64, bytes: [UInt8])] = []
        var placed = false
        for segment in segments {
            let segmentEnd = segment.offset + UInt64(segment.bytes.count)
            let end = start + UInt64(payload.count)
            if segmentEnd < start {
                result.append(segment)
            } else if end < segment.offset {
                if !placed { result.append((start, payload)); placed = true }
                result.append(segment)
            } else {
                let lower = min(start, segment.offset)
                let upper = max(end, segmentEnd)
                var merged = [UInt8](repeating: 0, count: Int(upper - lower))
                merged.replaceSubrange(Int(segment.offset - lower)..<Int(segmentEnd - lower),
                                       with: segment.bytes)
                merged.replaceSubrange(Int(start - lower)..<Int(end - lower),
                                       with: payload)
                start = lower
                payload = merged
            }
        }
        if !placed { result.append((start, payload)) }
        segments = result
    }

    mutating func finish(offset: UInt64) {
        finOffset = offset
    }

    mutating func read(maximumLength: Int) -> Data {
        guard maximumLength > 0, let first = segments.first,
              first.offset == readOffset, !first.bytes.isEmpty else {
            return Data()
        }
        let count = min(maximumLength, first.bytes.count)
        let chunk = Data(first.bytes.prefix(count))
        if count == first.bytes.count {
            segments.removeFirst()
        } else {
            segments[0].bytes.removeFirst(count)
            segments[0].offset += UInt64(count)
        }
        readOffset += UInt64(count)
        return chunk
    }
}

/// QUIC 流的状态。Connection 在内部队列上访问，SwiftQUICStream 只是句柄。
final class QUICStreamState: @unchecked Sendable {
    struct PendingReceive {
        let completion: (Data?, Bool, Error?) -> Void
        let maximumLength: Int
    }

    let id: UInt64
    var sendData: [UInt8] = []
    var sendBaseOffset: UInt64 = 0
    var sentOffset: UInt64 = 0
    var sendEndOffset: UInt64 { sendBaseOffset + UInt64(sendData.count) }
    var acked = QUICRangeSet()
    var retransmit: [Range<UInt64>] = []
    var finQueued = false
    var finSent = false
    var finAcked = false
    var maxStreamData: UInt64 = 0
    var sendStopped = false
    var cancelled = false

    var receiveBuffer = QUICReceiveBuffer()
    var recvLimit: UInt64 = 0
    var maxReceivedOffset: UInt64 = 0
    var pendingReceive: PendingReceive?
    var failure: Error?
    var onFailure: ((Error) -> Void)?

    init(id: UInt64) {
        self.id = id
    }
}
