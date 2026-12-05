import Foundation

/// mieru 的 UDP 承载（PacketUnderlay）客户端：`transport: UDP` 时，到服务器的
/// 连接是一个 UDP socket，每个数据报承载一个 mieru segment。
///
/// 协议依据（enfein/mieru v3 pkg/protocol）：
///
/// - `underlay_packet.go` 定义单个数据报的封装与 MTU：
///
///       nonce(24) | AEAD(metadata 32) | [prefix padding] | [AEAD(payload)] | suffix padding
///
///   metadata 与 payload 用**同一个 nonce** 分别做 XChaCha20-Poly1305；payload
///   不加密时不占字节；padding 不加密，由 metadata 的 prefixLen/suffixLen 定位。
///   `packetOverhead = nonce(24) + metadata(32) + tag(16)*2 = 88`，分片大小
///   `maxFragmentSize = MTU - packetOverhead`。
///
/// - `metadata.go` 定义 32 字节 metadata：
///   session 段（open/close）：protocol / timestamp / sessionID / seq / status /
///   payloadLen / suffixLen；data-ack 段：再带 unAckSeq / windowSize / fragment /
///   prefixLen / suffixLen。timestamp 是分钟数，接收侧容忍 ±1 分钟。
///
/// - `session.go` 的 PacketTransport 分支提供可靠性：发出的 segment 进入 sendBuf，
///   RTO 超时重传（指数退避、上限 20 次）；对端 segment 的 unAckSeq 完成累积确认；
///   收到的 segment 按 seq 进 recvBuf，连续后交付应用；data/ack 段与 ACK 心跳都
///   携带 unAckSeq/windowSize。本实现遵循同一套语义，不使用上游代码。
///
/// 与 TCP 传输相同，SOCKS5 请求作为 openSessionRequest 的 inner payload 捎带
/// （`MaxSessionOpenPayload = 1024`），服务端 `Session.Read` 把它当应用数据读出。
final class MieruPacketSession: MieruAppSession, @unchecked Sendable {
    /// 未确认的已发 segment（data / openSessionRequest；close 是一次性的）。
    private struct Pending {
        var header: MieruPacketHeader
        var payload: Data
        var txCount: Int
        var txTime: TimeInterval
        var timeout: TimeInterval
    }

    /// 已收但尚未连续交付的 segment。
    private struct Incoming {
        let protocolType: UInt8
        let seq: UInt32
        let payload: Data
    }

    static let nonceLen = 24
    static let metadataLen = 32
    static let tagLen = 16
    /// metadata 密文部分的固定长度（nonce + metadata + tag）。
    static let fixedOverhead = nonceLen + metadataLen + tagLen
    /// 一个 segment 的额外开销上限（metadata 与 payload 各一个 tag）。
    static let maxDatagramOverhead = nonceLen + metadataLen + tagLen * 2

    private static let initialRTO: TimeInterval = 1.0
    private static let backoff: TimeInterval = 1.5
    private static let maxRTO: TimeInterval = 10.0
    private static let txCountLimit = 20
    private static let heartbeatInterval: TimeInterval = 5.0
    /// 本端通告的接收窗口（segment 数；server 用它做发送流控）。
    private static let receiveWindowSize: UInt16 = 256
    /// sendBuf 的实际上限，避免对端通告窗口异常时无限堆积。
    private static let maxSendWindow = 1024

    private let fd: Int32
    private let cipher: MieruPacketCipher
    let sessionID: UInt32
    private let mtu: Int
    private let fragmentSize: Int
    private let padding: MieruTrafficPattern?

    private let lock = NSCondition()
    private var closed = false
    private var closeError: Error?
    private var established = false
    private var nextSend: UInt32 = 0
    private var nextRecv: UInt32 = 0
    private var sendQueue: [Pending] = []
    private var sendQueueHead = 0
    private var sendBuf: [UInt32: Pending] = [:]
    private var recvBuf: [UInt32: Incoming] = [:]
    private var appBuffer = Data()
    private var appBufferOffset = 0
    private var appBufferAvailable: Int { appBuffer.count - appBufferOffset }
    private var remoteWindow = 16
    private var lastSendTime: TimeInterval = 0

    /// 自检诊断计数（仅统计，不参与协议）。
    private var sentDatagrams = 0
    private var receivedDatagrams = 0
    private var retransmissions = 0
    private var duplicateSegments = 0
    /// 应用数据缓冲高/低水位：缓冲过深时通告零窗口，读走后再放宽。
    private static let appBufferHighWater = 512 * 1024
    private static let appBufferLowWater = 256 * 1024
    private var advertisedWindowZero = false

    fileprivate init(fd: Int32, cipher: MieruPacketCipher, sessionID: UInt32, mtu: Int,
                     padding: MieruTrafficPattern?) {
        self.fd = fd
        self.cipher = cipher
        self.sessionID = sessionID
        self.mtu = mtu
        self.fragmentSize = MieruPacketSession.fragmentSize(mtu: mtu)
        self.padding = padding
        self.lastSendTime = MieruPacketSession.now()
    }

    static func fragmentSize(mtu: Int) -> Int {
        max(1, mtu - maxDatagramOverhead)
    }

    private static func now() -> TimeInterval {
        Date().timeIntervalSinceReferenceDate
    }

    // MARK: - 生命周期

    func start() {
        let receiver = Thread { [self] in receiverLoop() }
        receiver.name = "mieru-packet-recv"
        receiver.stackSize = 256 * 1024
        receiver.start()
        let timer = Thread { [self] in timerLoop() }
        timer.name = "mieru-packet-timer"
        timer.stackSize = 256 * 1024
        timer.start()
    }

    /// 发送 openSessionRequest（payload 捎带 SOCKS5 请求），等待 openSessionResponse。
    /// 超时以 `timeout` 为上限；底层 RTO 重传由 timer 线程负责。
    func sendOpenRequest(_ request: Data, timeout: TimeInterval) throws {
        guard request.count <= 1024 else {
            throw MieruError.message("openSessionRequest 载荷 \(request.count)B 超过上限 1024B")
        }
        var header = MieruPacketHeader(protocolType: MieruProtocol.openSessionRequest,
                                       sessionID: sessionID, seq: 0)
        header.payloadLen = UInt16(request.count)
        let deadline = Date().addingTimeInterval(timeout)

        lock.lock()
        nextSend = 1
        let pending = Pending(header: header, payload: request, txCount: 1,
                              txTime: MieruPacketSession.now(),
                              timeout: MieruPacketSession.initialRTO)
        sendBuf[0] = pending
        do {
            try sendPendingLocked(pending)
        } catch {
            lock.unlock()
            close(reason: error)
            throw error
        }
        while !established && !closed {
            let now = Date()
            if now >= deadline {
                lock.unlock()
                let error = MieruError.message("mieru UDP 握手超时（\(Int(timeout))s）")
                close(reason: error)
                throw error
            }
            lock.wait(until: min(deadline, now.addingTimeInterval(0.2)))
        }
        let error = closeError
        let ok = established
        lock.unlock()
        guard ok else {
            throw error ?? MieruError.message("mieru UDP 握手失败")
        }
    }

    func finishSend() throws {
        // 半关闭不发双向销毁会话的 closeSessionRequest（遵循 C-2；cancel() 才发关闭）。
    }

    func cancel() {
        lock.lock()
        if !closed {
            let header = MieruPacketHeader(protocolType: MieruProtocol.closeSessionRequest,
                                           sessionID: sessionID, seq: nextSend)
            nextSend &+= 1
            let pending = Pending(header: header, payload: Data(), txCount: 1,
                                  txTime: MieruPacketSession.now(),
                                  timeout: MieruPacketSession.initialRTO)
            try? sendPendingLocked(pending)
        }
        lock.unlock()
        close(reason: nil)
    }

    private func close(reason: Error?) {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        closeError = reason
        lock.broadcast()
        lock.unlock()
        // 唤醒阻塞在 recv() 的接收线程；fd 由接收线程在退出时关闭。
        shutdown(fd, SHUT_RDWR)
    }

    /// 自检统计：发送/接收数据报数、本端重传次数、收到的重复 segment 数
    /// （重复 segment = 对端重传的证据，丢包自检用）。
    func diagnostics() -> (sent: Int, received: Int, retransmissions: Int,
                           duplicateSegments: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (sentDatagrams, receivedDatagrams, retransmissions, duplicateSegments)
    }

    // MARK: - 应用数据读写

    func writeApp(_ data: Data) throws {
        guard !data.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        try ensureOpenLocked()

        let base = data.startIndex
        var offset = 0
        while offset < data.count {
            let n = min(fragmentSize, data.count - offset)
            let chunk = Data(data[(base + offset)..<(base + offset + n)])
            offset += n
            var header = MieruPacketHeader(protocolType: MieruProtocol.dataClientToServer,
                                           sessionID: sessionID, seq: nextSend)
            header.payloadLen = UInt16(n)
            nextSend &+= 1
            sendQueue.append(Pending(header: header, payload: chunk, txCount: 0,
                                     txTime: 0, timeout: 0))
        }

        try flushLocked()
        // 按对端窗口施加背压：sendQueue 全部进入 sendBuf 才能返回。
        while sendQueueHead < sendQueue.count && !closed {
            lock.wait(until: Date(timeIntervalSinceNow: 0.2))
            try ensureOpenLocked()
            try flushLocked()
        }
        try ensureOpenLocked()
    }

    func readApp(max: Int) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        while true {
            if appBufferAvailable > 0 {
                return takeAppDataLocked(max: max)
            }
            if closed {
                if let error = closeError { throw error }
                return nil
            }
            lock.wait(until: Date(timeIntervalSinceNow: 0.5))
        }
    }

    /// 带截止时间的读取，供握手阶段使用。
    func readApp(max: Int, deadline: Date) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        while true {
            if appBufferAvailable > 0 {
                return takeAppDataLocked(max: max)
            }
            if closed {
                if let error = closeError { throw error }
                return nil
            }
            if Date() >= deadline {
                throw MieruError.message("mieru UDP 读取响应超时")
            }
            lock.wait(until: min(deadline, Date(timeIntervalSinceNow: 0.2)))
        }
    }

    /// 把握手阶段多读出的字节塞回应用缓冲。
    func prependAppData(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        if appBufferAvailable == 0 {
            appBuffer = data
            appBufferOffset = 0
        } else {
            var combined = Data(capacity: data.count + appBufferAvailable)
            combined.append(data)
            let s = appBuffer.startIndex + appBufferOffset
            combined.append(appBuffer[s..<appBuffer.endIndex])
            appBuffer = combined
            appBufferOffset = 0
        }
        lock.unlock()
    }

    private func takeAppDataLocked(max: Int) -> Data {
        let avail = appBufferAvailable
        let n = min(Swift.max(1, max), avail)
        let out: Data
        if appBufferOffset == 0 && n == appBuffer.count {
            out = appBuffer
            appBuffer = Data()
        } else {
            let s = appBuffer.startIndex + appBufferOffset
            out = Data(appBuffer[s..<(s + n)])
            appBufferOffset += n
            if appBufferOffset == appBuffer.count {
                appBuffer = Data()
                appBufferOffset = 0
            } else if appBufferOffset >= 65_536 && appBufferOffset * 2 >= appBuffer.count {
                appBuffer.removeFirst(appBufferOffset)
                appBufferOffset = 0
            }
        }
        // 缓冲回落到低水位后立即补发一个带窗口的 ACK，让服务端恢复发送。
        if advertisedWindowZero && appBufferAvailable <= MieruPacketSession.appBufferLowWater {
            try? sendAckLocked()
        }
        return out
    }

    /// 通告给对端的接收窗口：应用缓冲过深时通告 0 做背压（与上游 recvQueue 窗口同义）。
    private func receiveWindowLocked() -> UInt16 {
        let window: UInt16 = appBufferAvailable > MieruPacketSession.appBufferHighWater
            ? 0 : MieruPacketSession.receiveWindowSize
        advertisedWindowZero = window == 0
        return window
    }

    // MARK: - 发送

    private func ensureOpenLocked() throws {
        if closed {
            if let error = closeError { throw error }
            throw MieruError.eof
        }
    }

    /// 把 sendQueue 里能塞进窗口的 segment 发出并移入 sendBuf。
    private func flushLocked() throws {
        while !closed && sendQueueHead < sendQueue.count {
            let window = min(remoteWindow, MieruPacketSession.maxSendWindow)
            if window <= 0 || sendBuf.count >= window { return }
            var pending = sendQueue[sendQueueHead]
            sendQueue[sendQueueHead].payload = Data()
            sendQueueHead += 1
            if sendQueueHead == sendQueue.count {
                sendQueue.removeAll(keepingCapacity: true)
                sendQueueHead = 0
            } else if sendQueueHead >= 64 && sendQueueHead * 2 >= sendQueue.count {
                sendQueue.removeFirst(sendQueueHead)
                sendQueueHead = 0
            }
            pending.txCount = 1
            pending.txTime = MieruPacketSession.now()
            pending.timeout = MieruPacketSession.initialRTO
            try sendPendingLocked(pending)
            sendBuf[pending.header.seq] = pending
        }
    }

    private func sendPendingLocked(_ pending: Pending) throws {
        var header = pending.header
        if MieruProtocol.isDataAck(header.protocolType) {
            header.unAckSeq = nextRecv
            header.windowSize = receiveWindowLocked()
        }
        let datagram = try MieruPacketCodec.encode(header: header, payload: pending.payload,
                                                   cipher: cipher, mtu: mtu, padding: padding)
        var sent = 0
        datagram.withUnsafeBytes { raw in
            sent = Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        if sent < 0 && errno == EINTR {
            datagram.withUnsafeBytes { raw in
                sent = Darwin.send(fd, raw.baseAddress, raw.count, 0)
            }
        }
        guard sent == datagram.count else {
            throw MieruError.message("mieru UDP 发送失败 errno=\(errno)")
        }
        sentDatagrams += 1
        lastSendTime = MieruPacketSession.now()
    }

    private func sendAckLocked() throws {
        guard established && !closed else { return }
        var header = MieruPacketHeader(protocolType: MieruProtocol.ackClientToServer,
                                       sessionID: sessionID,
                                       seq: nextSend > 0 ? nextSend - 1 : 0)
        header.unAckSeq = nextRecv
        header.windowSize = receiveWindowLocked()
        let pending = Pending(header: header, payload: Data(), txCount: 1,
                              txTime: MieruPacketSession.now(),
                              timeout: MieruPacketSession.initialRTO)
        try sendPendingLocked(pending)
    }

    // MARK: - 接收

    private func receiverLoop() {
        var buffer = [UInt8](repeating: 0, count: 2048)
        defer { Darwin.close(fd) }
        while true {
            lock.lock()
            let exiting = closed
            lock.unlock()
            if exiting { return }

            let n = recv(fd, &buffer, buffer.count, 0)
            if n < 0 {
                let code = errno
                if code == EAGAIN || code == EWOULDBLOCK || code == EINTR { continue }
                if code == ECONNREFUSED {
                    close(reason: MieruError.message("mieru UDP 服务器端口不可达"))
                } else {
                    lock.lock()
                    let wasClosed = closed
                    lock.unlock()
                    if !wasClosed {
                        close(reason: MieruError.message("mieru UDP 接收失败 errno=\(code)"))
                    }
                }
                return
            }
            if n == 0 { continue }
            handleDatagram(Data(buffer[0..<n]))
        }
    }

    private func handleDatagram(_ datagram: Data) {
        guard let decoded = MieruPacketCodec.decode(datagram, cipher: cipher) else {
            // UDP 上的噪声/损坏数据报按上游语义静默丢弃。
            return
        }
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        receivedDatagrams += 1
        var failure: Error?
        var gracefulClose = false
        let header = decoded.header
        // 与上游一致：只处理本会话的 segment（同一 key 下可能收到同服务器其它会话的包）。
        guard header.sessionID == sessionID else {
            lock.unlock()
            return
        }
        switch header.protocolType {
        case MieruProtocol.openSessionResponse:
            if header.status != 0 {
                failure = MieruError.message("服务器拒绝会话（status \(header.status)）")
                break
            }
            if header.seq < nextRecv {
                duplicateSegments += 1
            } else if header.seq &- nextRecv < UInt32(MieruPacketSession.receiveWindowSize) {
                recvBuf[header.seq] = Incoming(protocolType: header.protocolType,
                                               seq: header.seq, payload: decoded.payload)
                drainLocked()
            }
            // openSessionResponse 证明 openSessionRequest 已被服务端收到，直接确认。
            sendBuf.removeValue(forKey: 0)
            do { try sendAckLocked() } catch { failure = error }
        case MieruProtocol.dataServerToClient:
            if header.seq < nextRecv {
                duplicateSegments += 1
            } else if header.seq &- nextRecv < UInt32(MieruPacketSession.receiveWindowSize) {
                if recvBuf[header.seq] != nil { duplicateSegments += 1 }
                recvBuf[header.seq] = Incoming(protocolType: header.protocolType,
                                               seq: header.seq, payload: decoded.payload)
                drainLocked()
            }
            do {
                try handleAckLocked(header)
                try sendAckLocked()
            } catch {
                failure = error
            }
        case MieruProtocol.dataServerToClientLowEntropy:
            // 本客户端在配置阶段拒绝 UDP + lowEntropy；服务端因此不会发低熵下行。
            failure = MieruError.message("不支持的 low-entropy 下行数据段")
        case MieruProtocol.ackServerToClient:
            do { try handleAckLocked(header) } catch { failure = error }
        case MieruProtocol.closeSessionRequest:
            do { try sendCloseResponseLocked() } catch { failure = error }
            gracefulClose = failure == nil
        case MieruProtocol.closeSessionResponse:
            gracefulClose = true
        default:
            break
        }
        lock.unlock()
        if let failure {
            close(reason: failure)
        } else if gracefulClose {
            close(reason: nil)
        }
    }

    /// 按 seq 连续交付 recvBuf 中的 segment；openSessionResponse 在此推进状态。
    private func drainLocked() {
        var woke = false
        while let incoming = recvBuf.removeValue(forKey: nextRecv) {
            if incoming.protocolType == MieruProtocol.openSessionResponse {
                established = true
                if !incoming.payload.isEmpty {
                    if appBufferOffset == appBuffer.count {
                        appBuffer = incoming.payload
                        appBufferOffset = 0
                    } else {
                        appBuffer.append(incoming.payload)
                    }
                }
                woke = true
            } else if incoming.protocolType == MieruProtocol.dataServerToClient {
                if !incoming.payload.isEmpty {
                    if appBufferOffset == appBuffer.count {
                        appBuffer = incoming.payload
                        appBufferOffset = 0
                    } else {
                        appBuffer.append(incoming.payload)
                    }
                }
                woke = true
            }
            nextRecv &+= 1
        }
        if woke { lock.broadcast() }
    }

    private func handleAckLocked(_ header: MieruPacketHeader) throws {
        let unAckSeq = header.unAckSeq
        if !sendBuf.isEmpty && sendBuf.keys.contains(where: { $0 < unAckSeq }) {
            sendBuf = sendBuf.filter { $0.key >= unAckSeq }
        }
        remoteWindow = Int(header.windowSize)
        lock.broadcast()
        try flushLocked()
    }

    private func sendCloseResponseLocked() throws {
        var header = MieruPacketHeader(protocolType: MieruProtocol.closeSessionResponse,
                                       sessionID: sessionID, seq: nextSend)
        header.status = 0
        nextSend &+= 1
        let pending = Pending(header: header, payload: Data(), txCount: 1,
                              txTime: MieruPacketSession.now(),
                              timeout: MieruPacketSession.initialRTO)
        try sendPendingLocked(pending)
    }

    // MARK: - 重传 / 心跳

    private func timerLoop() {
        while true {
            lock.lock()
            if closed {
                lock.unlock()
                return
            }
            let now = MieruPacketSession.now()
            var next = now + 0.25
            for pending in sendBuf.values {
                next = min(next, pending.txTime + pending.timeout)
            }
            if established {
                next = min(next, lastSendTime + MieruPacketSession.heartbeatInterval)
            }
            lock.wait(until: Date(timeIntervalSinceNow: max(0.001, next - now)))
            if closed {
                lock.unlock()
                return
            }

            let current = MieruPacketSession.now()
            var failure: Error?
            if established && current - lastSendTime >= MieruPacketSession.heartbeatInterval {
                do { try sendAckLocked() } catch { failure = error }
            }
            if failure == nil && !sendBuf.isEmpty {
                let due = sendBuf
                for (seq, pending) in due where current - pending.txTime >= pending.timeout {
                    if pending.txCount >= MieruPacketSession.txCountLimit {
                        failure = MieruError.message(
                            "mieru UDP 重传次数过多（session \(sessionID), seq \(seq)）")
                        break
                    }
                    var resent = pending
                    resent.txCount += 1
                    resent.timeout = min(resent.timeout * MieruPacketSession.backoff,
                                         MieruPacketSession.maxRTO)
                    resent.txTime = current
                    sendBuf[seq] = resent
                    retransmissions += 1
                    do { try sendPendingLocked(resent) } catch { failure = error; break }
                }
            }
            lock.unlock()
            if let failure {
                close(reason: failure)
                return
            }
        }
    }
}

// MARK: - 单个数据报的编解码

struct MieruPacketHeader {
    var protocolType: UInt8
    var sessionID: UInt32
    var seq: UInt32
    var unAckSeq: UInt32 = 0
    var windowSize: UInt16 = 0
    var fragment: UInt8 = 0
    var status: UInt8 = 0
    var prefixLen: UInt8 = 0
    var payloadLen: UInt16 = 0
    var suffixLen: UInt8 = 0
}

/// stateless 的每报文 AEAD：metadata 加密时生成 nonce（含用户提示位），
/// payload 复用同一 nonce 再加密一次，与上游 `aeadBlockCipher` 行为一致。
/// 同一数据报的 metadata 与 payload 共享同一个 HChaCha20 子密钥，只派生一次。
struct MieruPacketCipher {
    let key: Data
    let userName: Data

    func sealDatagram(metadata: [UInt8], prefix: [UInt8],
                      payload: Data, suffix: [UInt8]) -> Data {
        precondition(metadata.count == MieruPacketSession.metadataLen)
        var nonce = mieruRandomBytes(MieruPacketSession.nonceLen)
        mieruApplyUserHint(&nonce, userName: userName)
        let payloadWireLen = payload.isEmpty ? 0 : payload.count + MieruPacketSession.tagLen
        var out = Data(capacity: MieruPacketSession.fixedOverhead + prefix.count + payloadWireLen + suffix.count)
        out.append(contentsOf: nonce)
        nonce.withUnsafeBufferPointer { nBuf in
            let nPtr = nBuf.baseAddress!
            let subkey = MieruCrypto.hchaCha20Key(key: key, noncePrefix16: nPtr)
            let tail8 = nPtr.advanced(by: 16)
            MieruCrypto.xSealInto(subkey: subkey, nonceTail8: tail8, plaintext: metadata, into: &out)
            if !prefix.isEmpty { out.append(contentsOf: prefix) }
            if !payload.isEmpty {
                MieruCrypto.xSealInto(subkey: subkey, nonceTail8: tail8, plaintext: payload, into: &out)
            }
            if !suffix.isEmpty { out.append(contentsOf: suffix) }
        }
        return out
    }

    func sealMetadata(_ metadata: [UInt8]) -> Data {
        sealDatagram(metadata: metadata, prefix: [], payload: Data(), suffix: [])
    }

    func sealPayload(_ payload: Data, nonce: Data) -> Data {
        MieruCrypto.xSeal(key: key, nonce24: nonce, plaintext: payload)
    }

    func openMetadata(_ encrypted: Data) -> (metadata: [UInt8], nonce: Data)? {
        guard encrypted.count == MieruPacketSession.fixedOverhead else { return nil }
        let nonce = Data(encrypted.prefix(MieruPacketSession.nonceLen))
        let ctStart = encrypted.startIndex + MieruPacketSession.nonceLen
        guard let plain = MieruCrypto.xOpen(key: key, nonce24: nonce,
                                            ciphertext: encrypted[ctStart..<encrypted.endIndex]),
              plain.count == MieruPacketSession.metadataLen else { return nil }
        return ([UInt8](plain), nonce)
    }

    func openPayload(_ ciphertext: Data, nonce: Data) -> Data? {
        MieruCrypto.xOpen(key: key, nonce24: nonce, ciphertext: ciphertext)
    }
}

enum MieruPacketCodec {
    struct Decoded {
        let header: MieruPacketHeader
        let payload: Data
    }

    static func encode(header: MieruPacketHeader, payload: Data, cipher: MieruPacketCipher,
                       mtu: Int, padding: MieruTrafficPattern?) throws -> Data {
        var header = header
        let payloadWireLen = payload.isEmpty ? 0 : payload.count + MieruPacketSession.tagLen
        let base = MieruPacketSession.fixedOverhead + payloadWireLen
        var prefix: [UInt8] = []
        var suffix: [UInt8] = []
        if let padding {
            let available = max(0, mtu - base)
            if MieruProtocol.isSession(header.protocolType) {
                let limit = min(available, padding.maxEndPaddingLen)
                if limit > 0 { suffix = MieruTrafficPattern.makePadding(maxLen: limit) }
            } else if MieruProtocol.isDataAck(header.protocolType) {
                let middleLimit = min(available, padding.maxMiddlePaddingLen)
                if middleLimit > 0 { prefix = MieruTrafficPattern.makePadding(maxLen: middleLimit) }
                let endLimit = min(available - prefix.count, padding.maxEndPaddingLen)
                if endLimit > 0 { suffix = MieruTrafficPattern.makePadding(maxLen: endLimit) }
            }
        }
        header.prefixLen = UInt8(prefix.count)
        header.suffixLen = UInt8(suffix.count)
        header.payloadLen = payload.isEmpty ? 0 : UInt16(payload.count)

        let metadata = metadataBytes(header)
        let out = cipher.sealDatagram(metadata: metadata, prefix: prefix,
                                      payload: payload, suffix: suffix)
        guard out.count <= mtu else {
            throw MieruError.message("mieru UDP 数据报 \(out.count)B 超过 MTU \(mtu)")
        }
        return out
    }

    static func decode(_ datagram: Data, cipher: MieruPacketCipher) -> Decoded? {
        guard datagram.count >= MieruPacketSession.fixedOverhead else { return nil }
        let base = datagram.startIndex
        let metaCipherSlice = datagram[(base + MieruPacketSession.nonceLen)..<(base + MieruPacketSession.fixedOverhead)]
        return datagram.withUnsafeBytes { raw -> Decoded? in
            guard let nPtr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let subkey = MieruCrypto.hchaCha20Key(key: cipher.key, noncePrefix16: nPtr)
            let tail8 = nPtr.advanced(by: 16)
            guard let metaPlain = MieruCrypto.xOpen(subkey: subkey, nonceTail8: tail8,
                                                    ciphertext: metaCipherSlice),
                  metaPlain.count == MieruPacketSession.metadataLen else { return nil }
            let metadataBytes = [UInt8](metaPlain)

            // metadata.go：timestamp 是「分钟」，接收侧容忍 ±1 分钟。
            let timestamp = beUInt32(metadataBytes, 2)
            let current = UInt32(Date().timeIntervalSince1970 / 60)
            guard abs(Int64(current) - Int64(timestamp)) <= 1 else { return nil }

            var metadata = MieruMetadata()
            metadata.data = metadataBytes
            var header = MieruPacketHeader(protocolType: metadata.protocolType,
                                           sessionID: metadata.sessionID,
                                           seq: metadata.seq)
            if MieruProtocol.isSession(header.protocolType) {
                header.status = metadata.status
                header.payloadLen = metadata.payloadLen
                header.suffixLen = metadata.sessionSuffixLen
                let payloadWireLen = header.payloadLen == 0
                    ? 0 : Int(header.payloadLen) + MieruPacketSession.tagLen
                guard datagram.count == MieruPacketSession.fixedOverhead
                        + payloadWireLen + Int(header.suffixLen) else { return nil }
                var payload = Data()
                if header.payloadLen > 0 {
                    let start = base + MieruPacketSession.fixedOverhead
                    let end = start + Int(header.payloadLen) + MieruPacketSession.tagLen
                    guard let plain = MieruCrypto.xOpen(subkey: subkey, nonceTail8: tail8,
                                                        ciphertext: datagram[start..<end]) else {
                        return nil
                    }
                    payload = plain
                }
                return Decoded(header: header, payload: payload)
            }

            guard MieruProtocol.isDataAck(header.protocolType) else { return nil }
            // 低熵编码只在 traffic-pattern 开启低熵时出现；本实现的 UDP 配置直接拒绝该组合。
            guard !MieruProtocol.isLowEntropy(header.protocolType) else { return nil }
            header.unAckSeq = metadata.unAckSeq
            header.windowSize = metadata.windowSize
            header.prefixLen = metadata.prefixLen
            header.payloadLen = metadata.dataPayloadLen
            header.suffixLen = metadata.suffixLen
            let prefixLen = Int(header.prefixLen)
            let payloadWireLen = header.payloadLen == 0
                ? 0 : Int(header.payloadLen) + MieruPacketSession.tagLen
            guard datagram.count == MieruPacketSession.fixedOverhead
                    + prefixLen + payloadWireLen + Int(header.suffixLen) else { return nil }
            var payload = Data()
            if header.payloadLen > 0 {
                let start = base + MieruPacketSession.fixedOverhead + prefixLen
                let end = start + Int(header.payloadLen) + MieruPacketSession.tagLen
                guard let plain = MieruCrypto.xOpen(subkey: subkey, nonceTail8: tail8,
                                                    ciphertext: datagram[start..<end]) else {
                    return nil
                }
                payload = plain
            }
            return Decoded(header: header, payload: payload)
        }
    }

    private static func metadataBytes(_ header: MieruPacketHeader) -> [UInt8] {
        if MieruProtocol.isSession(header.protocolType) {
            return MieruMetadata.session(protocol: header.protocolType,
                                         sessionID: header.sessionID, seq: header.seq,
                                         status: header.status,
                                         payloadLen: header.payloadLen,
                                         suffixLen: header.suffixLen).data
        }
        return MieruMetadata.data(protocol: header.protocolType,
                                  sessionID: header.sessionID, seq: header.seq,
                                  unAckSeq: header.unAckSeq,
                                  windowSize: header.windowSize,
                                  fragment: header.fragment,
                                  prefixLen: header.prefixLen,
                                  payloadLen: header.payloadLen,
                                  suffixLen: header.suffixLen).data
    }

    private static func beUInt32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }
}

// MARK: - 客户端入口

enum MieruPacketClient {
    /// 建立一条 UDP 承载的 mieru 会话并完成 SOCKS5 命令握手。
    static func connect(_ cfg: MieruClientConfig, command: UInt8, targetHost: String,
                        targetPort: UInt16, timeout: TimeInterval) throws -> MieruPacketSession {
        guard !cfg.server.isEmpty, cfg.port > 0 else {
            throw MieruError.message("server/port is required")
        }
        guard !cfg.username.isEmpty, !cfg.password.isEmpty else {
            throw MieruError.message("username/password is required")
        }
        guard cfg.mtu >= 1280, cfg.mtu <= 1500 else {
            throw MieruError.message("mtu \(cfg.mtu) 超出 [1280, 1500]")
        }

        let fd = try openConnectedUDPSocket(host: cfg.server, port: cfg.port)
        let key = MieruClient.deriveKey(username: cfg.username, password: cfg.password)
        let cipher = MieruPacketCipher(key: key, userName: Data(cfg.username.utf8))
        let sessionID = UInt32.random(in: 1..<UInt32.max)
        let session = MieruPacketSession(fd: fd, cipher: cipher, sessionID: sessionID,
                                         mtu: cfg.mtu, padding: cfg.trafficPattern)
        session.start()

        var request = Data([5, command, 0])
        request.append(try MieruClient.socks5Address(host: targetHost, port: targetPort))
        do {
            try session.sendOpenRequest(request, timeout: timeout)
            var response = Data()
            let deadline = Date().addingTimeInterval(timeout)
            while true {
                guard let part = try session.readApp(max: 4096, deadline: deadline) else {
                    throw MieruError.message("mieru UDP 会话在 SOCKS5 响应前被关闭")
                }
                response.append(part)
                if let length = MieruClient.socks5ResponseLength(response),
                   response.count >= length {
                    guard response[1] == 0 else {
                        throw MieruError.message("服务器返回 socks5 错误码 \(response[1])")
                    }
                    if response.count > length {
                        session.prependAppData(Data(response.dropFirst(length)))
                    }
                    return session
                }
            }
        } catch {
            session.cancel()
            throw error
        }
    }

    /// 连接 UDP 服务器地址；connect() 后内核按对端过滤入站数据报，并让
    /// ICMP port unreachable 以 ECONNREFUSED 形式暴露出来（错误配置快速失败）。
    private static func openConnectedUDPSocket(host: String, port: UInt16) throws -> Int32 {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_protocol = IPPROTO_UDP
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &result)
        guard status == 0, let first = result else {
            throw MieruError.message(
                "mieru UDP 无法解析服务器地址 \(host):\(port)（\(String(cString: gai_strerror(status)))）")
        }
        defer { freeaddrinfo(result) }

        var lastError = "没有可用地址"
        var candidate: UnsafeMutablePointer<addrinfo>? = first
        while let info = candidate {
            let fd = socket(info.pointee.ai_family, info.pointee.ai_socktype,
                            info.pointee.ai_protocol)
            if fd >= 0 {
                ProxyTransport.bindDefaultPhysicalInterface(
                    fd: fd, addr: info.pointee.ai_addr, family: info.pointee.ai_family)
            }
            if fd < 0 {
                lastError = "socket errno=\(errno)"
            } else if Darwin.connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                // 调大内核 UDP 收发缓冲（尽力而为），吸收突发包。
                var sockBuf: Int32 = 2 * 1024 * 1024
                _ = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sockBuf,
                               socklen_t(MemoryLayout<Int32>.size))
                _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sockBuf,
                               socklen_t(MemoryLayout<Int32>.size))
                // 100ms 接收超时：接收线程借此轮询关闭标志；发送超时避免持锁阻塞。
                var recvTimeout = timeval(tv_sec: 0, tv_usec: 100_000)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &recvTimeout,
                           socklen_t(MemoryLayout<timeval>.size))
                var sendTimeout = timeval(tv_sec: 2, tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout,
                           socklen_t(MemoryLayout<timeval>.size))
                return fd
            } else {
                lastError = "connect errno=\(errno)"
                Darwin.close(fd)
            }
            candidate = info.pointee.ai_next
        }
        throw MieruError.message("mieru UDP 连接 \(host):\(port) 失败：\(lastError)")
    }
}
