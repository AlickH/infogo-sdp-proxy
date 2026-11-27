import Foundation
import Network
import Security

/// mux.cool：Xray 的 VLESS/VMess 多路复用帧，以及建立在它上面的
/// 会话池（多个逻辑 TCP 流共享一条上游连接）和 XUDP（UDP 关联）。
///
/// ── 帧格式（以 xtls/xray-core `common/mux/frame.go` 为准）─────────────────
///
///     metaLen(u16) | sessionID(u16) | status(1) | option(1)
///                  | [network(1) | port(u16) | atyp(1) | addr]   // 见下
///                  | [globalID(8)]                                // XUDP 的 New
///     [payloadLen(u16) | payload]                                 // option & 0x01
///
/// status 0x01=New、0x02=Keep、0x03=End、0x04=KeepAlive。
/// network 0x01=TCP、0x02=UDP；地址是「端口在前」，atyp 1=IPv4、2=域名、3=IPv6。
///
/// 传入任务的描述用的是 v2ray 1.x 的旧 mux 头（Version/Command/…），
/// 那个格式现在的 Xray 服务端已经不再解析；这里按现行 xray-core 实现，
/// 才能和 Xray / mihomo 互通。
///
/// 目标地址只在两种帧里出现：
///   - New：建立逻辑流；
///   - Keep + network=UDP：XUDP 的每包目标覆盖。Xray 服务端在回程的 UDP
///     响应里会带上每包的源地址，所以解码必须能处理它；发送方向我们每个
///     XUDP 关联只对应一个固定目标（见 `VLESSXUDPTransport`），不带。
///
/// GlobalID 只在 XUDP 的 New 帧里出现（8 字节，全 0 表示不走 XUDP 缓存）。
/// 服务端用它把不同 mux 会话里的 UDP 包归并到同一个 NAT 关联。
///
/// ── 线程模型 ──────────────────────────────────────────────────────────────
///
/// 一个 `VLESSMuxSession` 一个串行队列：帧的读写、逻辑流表、ID 分配、
/// 空闲计时都只在这个队列上。`ProxyStream` 的收发都从这里转出去，保证
/// 底层永远只有一个 receive 在途、send 按序。
enum VLESSMuxFrame {
    enum Status: UInt8 {
        case new = 0x01
        case keep = 0x02
        case end = 0x03
        case keepAlive = 0x04
    }

    static let optionData: UInt8 = 0x01
    static let optionError: UInt8 = 0x02

    static let networkTCP: UInt8 = 0x01
    static let networkUDP: UInt8 = 0x02

    /// 单个帧的载荷上限。xray 的 buf.Size 是 8192，超过服务端会拒绝。
    static let maxPayload = 8192

    struct Metadata {
        var sessionID: UInt16
        var status: Status
        var option: UInt8 = 0
        var network: UInt8? = nil
        /// New 的目标，或 XUDP 的每包目标覆盖
        var target: (host: String, port: UInt16)? = nil
        /// XUDP 的 New 帧在目标地址之后带 8 字节
        var globalID: [UInt8]? = nil
    }

    /// 元数据字节（不含前面 2 字节的长度字段）。
    static func metadataBytes(_ meta: Metadata) -> [UInt8]? {
        var out: [UInt8] = [
            UInt8(meta.sessionID >> 8), UInt8(meta.sessionID & 0xff),
            meta.status.rawValue, meta.option,
        ]
        if let network = meta.network {
            guard let target = meta.target,
                  let address = V2RayAddress.encode(host: target.host, port: target.port) else {
                return nil
            }
            out.append(network)
            out += address
        }
        if let globalID = meta.globalID {
            guard globalID.count == 8 else { return nil }
            out += globalID
        }
        guard out.count <= 512 else { return nil }
        return out
    }

    /// 组装一帧。`payload == nil` 时 option 里不要带 data。
    static func frame(_ meta: Metadata, payload: Data? = nil) -> Data? {
        guard let metaBytes = metadataBytes(meta) else { return nil }
        var out: [UInt8] = [UInt8(metaBytes.count >> 8), UInt8(metaBytes.count & 0xff)]
        out += metaBytes
        if let payload {
            guard payload.count <= maxPayload else { return nil }
            out += [UInt8(payload.count >> 8), UInt8(payload.count & 0xff)]
            out += payload
        }
        return Data(out)
    }

    static func newTCPStream(sessionID: UInt16, host: String, port: UInt16) -> Data? {
        frame(Metadata(sessionID: sessionID, status: .new, option: 0,
                       network: networkTCP, target: (host, port)))
    }

    /// 把一段字节切成不超过 `maxPayload` 的 Keep 帧。
    static func dataFrames(sessionID: UInt16, payload: [UInt8]) -> [Data] {
        var frames: [Data] = []
        var offset = 0
        while offset < payload.count {
            let end = min(offset + maxPayload, payload.count)
            guard let frame = frame(
                Metadata(sessionID: sessionID, status: .keep, option: optionData),
                payload: Data(payload[offset..<end])) else {
                return []
            }
            frames.append(frame)
            offset = end
        }
        return frames
    }

    /// 将一段载荷按 `maxPayload`(8192) 切分为连续的 mux.cool Keep+Data 帧，单次分配打包。
    static func packedDataFrames(sessionID: UInt16, payload: Data) -> Data {
        let total = payload.count
        guard total > 0 else { return Data() }
        let frameCount = (total + maxPayload - 1) / maxPayload
        var out = Data(count: total + frameCount * 8)
        let sidHi = UInt8(sessionID >> 8)
        let sidLo = UInt8(sessionID & 0xff)
        payload.withUnsafeBytes { srcRaw in
            out.withUnsafeMutableBytes { dstRaw in
                guard let src = srcRaw.baseAddress,
                      let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return
                }
                var srcOff = 0
                var dstOff = 0
                while srcOff < total {
                    let len = min(maxPayload, total - srcOff)
                    dst[dstOff] = 0
                    dst[dstOff + 1] = 4 // metaLen = 4
                    dst[dstOff + 2] = sidHi
                    dst[dstOff + 3] = sidLo
                    dst[dstOff + 4] = Status.keep.rawValue
                    dst[dstOff + 5] = optionData
                    dst[dstOff + 6] = UInt8(len >> 8)
                    dst[dstOff + 7] = UInt8(len & 0xff)
                    memcpy(dst + dstOff + 8, src + srcOff, len)
                    srcOff += len
                    dstOff += 8 + len
                }
            }
        }
        return out
    }

    static func end(sessionID: UInt16, error: Bool = false) -> Data? {
        frame(Metadata(sessionID: sessionID, status: .end,
                       option: error ? optionError : 0))
    }

    /// 解析 `metaLen` 字节的元数据。地址解码可能失败，失败即协议错误。
    static func decodeMetadata(_ bytes: [UInt8]) -> Metadata? {
        guard bytes.count >= 4 else { return nil }
        let sessionID = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
        guard let status = Status(rawValue: bytes[2]) else { return nil }
        var meta = Metadata(sessionID: sessionID, status: status, option: bytes[3])

        var index = 4
        // New 一定带目标；Keep 只有服务端回程的 UDP 包才带（目标覆盖）。
        let hasTarget = status == .new
            || (status == .keep && bytes.count > index && bytes[index] == networkUDP)
        if hasTarget {
            guard bytes.count >= index + 4 else { return nil }
            let network = bytes[index]
            index += 1
            guard network == networkTCP || network == networkUDP else { return nil }
            let port = UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])
            index += 2
            guard let address = V2RayAddress.decode(bytes, at: index) else { return nil }
            index += address.consumed
            meta.network = network
            meta.target = (address.host, port)
            if status == .new, network == networkUDP, bytes.count >= index + 8 {
                meta.globalID = Array(bytes[index..<(index + 8)])
            }
        }
        return meta
    }
}

/// mux 会话里的一个消费者：逻辑 TCP 流或 XUDP 关联。
/// 方法都在会话队列上调用。
protocol VLESSMuxConsumer: AnyObject {
    func deliverMuxPayload(_ payload: Data, dest: String?)
    func deliverMuxEOF()
    func deliverMuxError(_ error: Error)
}

/// 一条 mux.cool 上游连接：VLESS 请求头（cmd=mux）之后是帧流。
///
/// 生命周期：`start()` 起读取循环；空闲（没有逻辑流）超过 `idleTimeout`
/// 自行关闭并通知 `onClosed`，由池子摘掉；底层连接断开时把错误发给所有流。
final class VLESSMuxSession: @unchecked Sendable {
    /// 逻辑流上限（0 表示不限制，与 xray 的 MaxConcurrency 语义一致）。
    let maxConcurrency: Int
    let queue: DispatchQueue

    private let inner: ProxyStream
    private let idleTimeout: TimeInterval
    private var consumers: [UInt16: VLESSMuxConsumer] = [:]
    private var nextSessionID: UInt16 = 1
    private var idleTimer: DispatchWorkItem?
    private(set) var activeStreams = 0
    private var closed = false

    /// 在会话队列上回调；池子用它把这条连接摘掉。
    var onClosed: ((VLESSMuxSession) -> Void)?

    private static let rxReadSize = 262_144
    private static let maxCoalesceWriteBytes = 262_144

    // 写侧：帧按顺序排队，底层同时只有一个 send 在途。
    private struct PendingWrite: @unchecked Sendable {
        let data: Data
        let completion: ((Error?) -> Void)?
    }
    private var pendingWrites: [PendingWrite] = []
    private var pendingWriteHead = 0
    private var sending = false

    // 读侧：256 KiB 批量读 + O(1) 游标解帧（仅在 queue 上访问）。
    private var rxBuffer = Data()
    private var rxOffset = 0

    init(inner: ProxyStream, queue: DispatchQueue,
         maxConcurrency: Int, idleTimeout: TimeInterval) {
        self.inner = inner
        self.queue = queue
        self.maxConcurrency = maxConcurrency
        self.idleTimeout = idleTimeout
    }

    deinit {
        idleTimer?.cancel()
        // 池子/dialer 被释放时不能再留着这条上游连接（例如引擎停止后
        // DialerRegistry.removeAll()）。fail 已经 cancel 过时会话，这里幂等。
        inner.cancel()
    }

    func hasCapacity(_ count: Int = 1) -> Bool {
        !closed && (maxConcurrency <= 0 || activeStreams + count <= maxConcurrency)
    }

    func start() {
        // 先把要用的引用取出来：外层闭包不再隐式强持有 self（否则内层
        // [weak self] 会触发 capture 语义不一致的警告）。
        let queue = self.queue
        let inner = self.inner
        queue.async { [weak self] in
            inner.onFailure = { [weak self] error in
                guard let self else { return }
                queue.async { self.fail(error) }
            }
            self?.readLoop()
        }
    }

    // MARK: - 打开逻辑流

    /// 打开一条 TCP 逻辑流并立即把 New 帧写出去。会话已满 / 已关闭 /
    /// 目标地址无法编码时返回 nil（池子会把这次拨号报到上层）。
    func openStream(host: String, port: UInt16) -> VLESSMuxStream? {
        guard hasCapacity(), let id = allocateSessionID(),
              let frame = VLESSMuxFrame.newTCPStream(sessionID: id, host: host, port: port) else {
            return nil
        }
        let stream = VLESSMuxStream(session: self, sessionID: id, queue: queue)
        consumers[id] = stream
        activeStreams += 1
        cancelIdle()
        write(frame, completion: nil)
        return stream
    }

    /// 建立一个 XUDP 关联。New 帧要等第一个 UDP 包才发（New 必须捎带首包）。
    func openXUDP(host: String, port: UInt16,
                  ownsSession: Bool = false) -> VLESSXUDPTransport? {
        guard hasCapacity(), let id = allocateSessionID() else { return nil }
        guard let globalID = Self.randomGlobalID() else { return nil }
        let transport = VLESSXUDPTransport(session: self, sessionID: id,
                                           globalID: globalID,
                                           targetHost: host, targetPort: port,
                                           ownsSession: ownsSession)
        consumers[id] = transport
        activeStreams += 1
        cancelIdle()
        return transport
    }

    /// XUDP 关联用：服务端按 GlobalID 归并 NAT 映射，必须非全 0。
    private static func randomGlobalID() -> [UInt8]? {
        var bytes = [UInt8](repeating: 0, count: 8)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            return nil
        }
        if bytes.allSatisfy({ $0 == 0 }) { bytes[7] = 1 }
        return bytes
    }

    private func allocateSessionID() -> UInt16? {
        guard consumers.count < Int(UInt16.max) else { return nil }
        var attempts = 0
        while attempts < Int(UInt16.max) {
            let id = nextSessionID
            nextSessionID = nextSessionID == UInt16.max ? 1 : nextSessionID + 1
            if consumers[id] == nil { return id }
            attempts += 1
        }
        return nil
    }

    // MARK: - 写

    func write(_ frame: Data, completion: ((Error?) -> Void)?) {
        guard !closed else {
            completion?(DialerError.transport("mux 会话已关闭"))
            return
        }
        pendingWrites.append(PendingWrite(data: frame, completion: completion))
        pumpWrites()
    }

    /// 多帧按顺序写出，完成回调挂在最后一帧上（保证回调时前面的帧都已写入）。
    func write(frames: [Data], completion: @escaping (Error?) -> Void) {
        guard !frames.isEmpty else { completion(nil); return }
        guard !closed else {
            completion(DialerError.transport("mux 会话已关闭"))
            return
        }
        for (index, frame) in frames.enumerated() {
            pendingWrites.append(PendingWrite(
                data: frame, completion: index == frames.count - 1 ? completion : nil))
        }
        pumpWrites()
    }

    private func pumpWrites() {
        guard !sending, !closed else { return }
        guard pendingWriteHead < pendingWrites.count else {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
            return
        }
        let first = pendingWrites[pendingWriteHead]
        pendingWriteHead += 1
        var batch = first.data
        var singleCompletion = first.completion
        var batchCompletions: [(Error?) -> Void]? = nil

        if pendingWriteHead < pendingWrites.count && batch.count < Self.maxCoalesceWriteBytes {
            var total = batch.count
            var endIndex = pendingWriteHead
            while endIndex < pendingWrites.count {
                let nextCount = pendingWrites[endIndex].data.count
                if total + nextCount > Self.maxCoalesceWriteBytes { break }
                total += nextCount
                endIndex += 1
            }
            if endIndex > pendingWriteHead {
                var merged = Data(capacity: total)
                merged.append(batch)
                var comps: [(Error?) -> Void] = []
                if let firstComp = singleCompletion { comps.append(firstComp) }
                singleCompletion = nil
                for i in pendingWriteHead..<endIndex {
                    merged.append(pendingWrites[i].data)
                    if let comp = pendingWrites[i].completion { comps.append(comp) }
                }
                pendingWriteHead = endIndex
                batch = merged
                batchCompletions = comps
            }
        }
        if pendingWriteHead == pendingWrites.count {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
        } else if pendingWriteHead >= 64 && pendingWriteHead * 2 >= pendingWrites.count {
            pendingWrites.removeFirst(pendingWriteHead)
            pendingWriteHead = 0
        }
        sending = true
        inner.send(batch) { [weak self] error in
            guard let self else { return }
            self.queue.async {
                self.sending = false
                if let batchCompletions {
                    for comp in batchCompletions { comp(error) }
                } else {
                    singleCompletion?(error)
                }
                if let error {
                    self.fail(error)
                    return
                }
                self.pumpWrites()
            }
        }
    }

    // MARK: - 读

    private func readLoop() {
        guard !closed else { return }
        inner.receive(maximumLength: Self.rxReadSize) { [weak self] data, done, error in
            guard let self else { return }
            self.queue.async {
                self.handleReceive(data: data, done: done, error: error)
            }
        }
    }

    private func handleReceive(data: Data?, done: Bool, error: Error?) {
        guard !closed else { return }
        if let error {
            fail(error)
            return
        }
        if let data, !data.isEmpty {
            if rxOffset == rxBuffer.count {
                rxBuffer = data
                rxOffset = 0
            } else {
                rxBuffer.append(data)
            }
            drainRXBuffer()
            if closed { return }
        }
        if done {
            if rxOffset < rxBuffer.count {
                fail(DialerError.transport("mux 载荷被截断"))
            } else {
                fail(DialerError.transport("mux 连接被对端关闭"))
            }
            return
        }
        readLoop()
    }

    private func drainRXBuffer() {
        while !closed {
            let avail = rxBuffer.count - rxOffset
            guard avail >= 2 else { break }
            let base = rxBuffer.startIndex + rxOffset
            let metaLen = Int(rxBuffer[base]) << 8 | Int(rxBuffer[base + 1])
            // xray 的 Unmarshal 也按 512 拒绝：超长只可能是协议错位。
            guard metaLen >= 4, metaLen <= 512 else {
                fail(DialerError.transport("mux 元数据长度非法：\(metaLen)"))
                return
            }
            guard avail >= 2 + metaLen else { break }

            let meta: VLESSMuxFrame.Metadata
            if metaLen == 4 {
                let sid = UInt16(rxBuffer[base + 2]) << 8 | UInt16(rxBuffer[base + 3])
                guard let status = VLESSMuxFrame.Status(rawValue: rxBuffer[base + 4]),
                      status != .new else {
                    fail(DialerError.transport("mux 元数据解码失败"))
                    return
                }
                meta = VLESSMuxFrame.Metadata(sessionID: sid, status: status, option: rxBuffer[base + 5])
            } else {
                let metaBytes = [UInt8](rxBuffer[(base + 2)..<(base + 2 + metaLen)])
                guard let decoded = VLESSMuxFrame.decodeMetadata(metaBytes) else {
                    fail(DialerError.transport("mux 元数据解码失败"))
                    return
                }
                meta = decoded
            }

            if meta.option & VLESSMuxFrame.optionData != 0 {
                guard avail >= 2 + metaLen + 2 else { break }
                let payloadLenOff = base + 2 + metaLen
                let payloadLen = Int(rxBuffer[payloadLenOff]) << 8 | Int(rxBuffer[payloadLenOff + 1])
                guard avail >= 4 + metaLen + payloadLen else { break }
                let payload: Data
                if payloadLen == 0 {
                    payload = Data()
                } else {
                    let pStart = payloadLenOff + 2
                    payload = Data(rxBuffer[pStart..<(pStart + payloadLen)])
                }
                rxOffset += 4 + metaLen + payloadLen
                handle(meta, payload: payload)
            } else {
                rxOffset += 2 + metaLen
                handle(meta, payload: nil)
            }
        }
        if rxOffset == rxBuffer.count {
            rxBuffer = Data()
            rxOffset = 0
        } else if rxOffset >= 65_536 && rxOffset * 2 >= rxBuffer.count {
            rxBuffer.removeFirst(rxOffset)
            rxOffset = 0
        }
    }

    private func handle(_ meta: VLESSMuxFrame.Metadata, payload: Data?) {
        switch meta.status {
        case .new:
            // 只有反向 mux 才会由服务端发 New；我们没有实现反向代理。
            fail(DialerError.transport("mux 服务端不应发送 New 帧"))
        case .keepAlive:
            break
        case .end:
            guard let consumer = consumers[meta.sessionID] else { return }
            if let payload, !payload.isEmpty {
                let dest = meta.target.map { target -> String in
                    target.host.contains(":") ? "[\(target.host)]:\(target.port)"
                                              : "\(target.host):\(target.port)"
                }
                consumer.deliverMuxPayload(payload, dest: dest)
            }
            removeConsumer(meta.sessionID)
            consumer.deliverMuxEOF()
        case .keep:
            guard let consumer = consumers[meta.sessionID] else {
                // 已经 End/取消的会话还会收到少量在途帧，直接丢弃。
                return
            }
            if meta.option & VLESSMuxFrame.optionError != 0 {
                removeConsumer(meta.sessionID)
                consumer.deliverMuxError(DialerError.transport("mux 对端返回错误"))
                return
            }
            guard let payload else { return }
            let dest = meta.target.map { target -> String in
                target.host.contains(":") ? "[\(target.host)]:\(target.port)"
                                          : "\(target.host):\(target.port)"
            }
            consumer.deliverMuxPayload(payload, dest: dest)
        }
    }

    // MARK: - 会话生命周期

    /// 摘掉一个消费者。由流自己在 End/取消/超缓冲时调用，幂等。
    func removeConsumer(_ sessionID: UInt16) {
        guard consumers.removeValue(forKey: sessionID) != nil else { return }
        activeStreams -= 1
        if activeStreams <= 0, !closed {
            scheduleIdleClose()
        }
    }

    /// 给流发 End（取消 / 超缓冲时）。不等待回程 End。
    func sendEnd(sessionID: UInt16) {
        guard let frame = VLESSMuxFrame.end(sessionID: sessionID) else { return }
        write(frame, completion: nil)
    }

    private func scheduleIdleClose() {
        idleTimer?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            guard !self.closed, self.activeStreams <= 0 else { return }
            self.fail(DialerError.transport("mux 会话空闲超时"))
        }
        idleTimer = work
        queue.asyncAfter(deadline: .now() + idleTimeout, execute: work)
    }

    private func cancelIdle() {
        idleTimer?.cancel()
        idleTimer = nil
    }

    /// 主动关闭（池子摘除 / XUDP 专用连接用）。
    func close() {
        queue.async { self.fail(DialerError.transport("mux 会话已关闭")) }
    }

    private func fail(_ error: Error) {
        guard !closed else { return }
        closed = true
        cancelIdle()
        let pending = pendingWriteHead < pendingWrites.count
            ? Array(pendingWrites[pendingWriteHead...])
            : []
        pendingWrites.removeAll()
        pendingWriteHead = 0
        rxBuffer = Data()
        rxOffset = 0
        for item in pending { item.completion?(error) }
        inner.cancel()
        let openConsumers = consumers
        consumers.removeAll()
        activeStreams = 0
        for (_, consumer) in openConsumers {
            consumer.deliverMuxError(error)
        }
        onClosed?(self)
    }
}

/// 一条逻辑 TCP 流。对转发层是普通的 `ProxyStream`。
final class VLESSMuxStream: ProxyStream, VLESSMuxConsumer, @unchecked Sendable {
    /// 单条流最多缓冲这么多下行字节。转发层背压不及时时不能无限吃内存。
    private static let maxBuffered = 4 * 1024 * 1024

    private weak var session: VLESSMuxSession?
    private let sessionID: UInt16
    private let queue: DispatchQueue

    private var inbound = Data()
    private var inboundOffset = 0
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMax = 0
    private var writeClosed = false
    private var cancelled = false

    var onFailure: ((Error) -> Void)?

    init(session: VLESSMuxSession, sessionID: UInt16, queue: DispatchQueue) {
        self.session = session
        self.sessionID = sessionID
        self.queue = queue
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard let session else {
            completion(DialerError.transport("mux 会话已释放"))
            return
        }
        queue.async {
            if let failure = self.failure {
                completion(failure)
                return
            }
            if self.writeClosed || self.cancelled {
                completion(DialerError.transport("mux 流写侧已关闭"))
                return
            }
            guard !data.isEmpty else { completion(nil); return }
            let packed = VLESSMuxFrame.packedDataFrames(sessionID: self.sessionID, payload: data)
            session.write(packed, completion: completion)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async {
            if let failure = self.failure {
                completion(nil, true, failure)
                return
            }
            if self.pendingReceive != nil {
                completion(nil, true, DialerError.transport("mux 并发读取"))
                return
            }
            if self.inbound.count > self.inboundOffset {
                let chunk = self.takeInbound(maxLen: max(1, maximumLength))
                completion(chunk, false, nil)
                return
            }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            self.pendingReceive = completion
            self.pendingMax = max(1, maximumLength)
        }
    }

    func finishSend() {
        queue.async {
            guard !self.writeClosed, !self.cancelled, self.failure == nil else { return }
            self.writeClosed = true
            self.session?.sendEnd(sessionID: self.sessionID)
        }
    }

    func cancel() {
        queue.async {
            guard !self.cancelled else { return }
            self.cancelled = true
            // 主动取消要发 End，让服务端释放目标连接；已发过 End 就不重复。
            if !self.writeClosed, self.failure == nil {
                self.session?.sendEnd(sessionID: self.sessionID)
            }
            self.session?.removeConsumer(self.sessionID)
            self.inbound = Data()
            self.inboundOffset = 0
            if let completion = self.pendingReceive {
                self.pendingReceive = nil
                self.pendingMax = 0
                completion(nil, true, nil)
            }
        }
    }

    // MARK: - VLESSMuxConsumer（都在会话队列上）

    func deliverMuxPayload(_ payload: Data, dest: String?) {
        guard !eof, !cancelled, failure == nil else { return }
        let buffered = inbound.count - inboundOffset
        if buffered == 0, let completion = pendingReceive, payload.count <= pendingMax {
            pendingReceive = nil
            pendingMax = 0
            completion(payload, false, nil)
            return
        }
        if buffered == 0 {
            inbound = payload
            inboundOffset = 0
        } else {
            inbound.append(payload)
        }
        if inbound.count - inboundOffset > Self.maxBuffered {
            failLocally(DialerError.transport("mux 流缓冲超限"))
            return
        }
        deliverPending()
    }

    func deliverMuxEOF() {
        guard failure == nil, !cancelled else { return }
        eof = true
        deliverPending()
    }

    func deliverMuxError(_ error: Error) {
        guard failure == nil, !cancelled else { return }
        failure = error
        let completion = pendingReceive
        pendingReceive = nil
        pendingMax = 0
        completion?(nil, false, error)
        if let handler = onFailure {
            onFailure = nil
            handler(error)
        }
    }

    private func takeInbound(maxLen: Int) -> Data {
        let avail = inbound.count - inboundOffset
        if avail <= maxLen && inboundOffset == 0 {
            let out = inbound
            inbound = Data()
            return out
        }
        let count = min(avail, maxLen)
        let start = inbound.startIndex + inboundOffset
        let chunk = Data(inbound[start..<(start + count)])
        inboundOffset += count
        if inboundOffset == inbound.count {
            inbound = Data()
            inboundOffset = 0
        } else if inboundOffset >= 65_536 && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return chunk
    }

    private func deliverPending() {
        guard let completion = pendingReceive else { return }
        if inbound.count > inboundOffset {
            let chunk = takeInbound(maxLen: max(1, pendingMax))
            pendingReceive = nil
            pendingMax = 0
            completion(chunk, false, nil)
        } else if let failure {
            pendingReceive = nil
            pendingMax = 0
            completion(nil, false, failure)
        } else if eof {
            pendingReceive = nil
            pendingMax = 0
            completion(nil, true, nil)
        }
    }

    private func failLocally(_ error: Error) {
        cancelled = true
        session?.sendEnd(sessionID: sessionID)
        session?.removeConsumer(sessionID)
        inbound = Data()
        inboundOffset = 0
        let completion = pendingReceive
        pendingReceive = nil
        pendingMax = 0
        completion?(nil, false, error)
        if let handler = onFailure {
            onFailure = nil
            handler(error)
        }
    }
}

/// XUDP：把一条 mux 会话上的 UDP 关联适配成引擎的 `UDPFlowTransport`。
///
/// 帧序列：首包 `New + UDP 目标 + GlobalID + payload`，之后每包一个
/// `Keep + payload`。目标由引擎按 5-tuple 固定，所以后续包不再重复目标
/// （服务端把目标绑定在 New 建立的关联上，与 xray 的 xudp 写入器一致）。
/// 回程是服务端发来的 Keep 帧，载荷即响应数据。
final class VLESSXUDPTransport: UDPFlowTransport, VLESSMuxConsumer, @unchecked Sendable {
    private let session: VLESSMuxSession
    private let sessionID: UInt16
    private let globalID: [UInt8]
    private let targetHost: String
    private let targetPort: UInt16
    /// xudp 单独使用（mux 未开）时，这条会话只服务这个关联，关闭时一起拆掉。
    private let ownsSession: Bool

    private let lock = NSLock()
    private var replies: [(payload: Data, address: String)] = []
    private var repliesHead = 0
    private let semaphore = DispatchSemaphore(value: 0)

    // 以下只在 session.queue 上访问
    private var started = false
    private var closed = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }

    private var fallbackAddress: String {
        targetHost.contains(":") ? "[\(targetHost)]:\(targetPort)"
                                 : "\(targetHost):\(targetPort)"
    }

    init(session: VLESSMuxSession, sessionID: UInt16, globalID: [UInt8],
         targetHost: String, targetPort: UInt16, ownsSession: Bool) {
        self.session = session
        self.sessionID = sessionID
        self.globalID = globalID
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.ownsSession = ownsSession
    }

    // MARK: - UDPFlowTransport

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard payload.count <= VLESSMuxFrame.maxPayload else {
            return DialerError.transport(
                "XUDP 单包 \(payload.count)B 超过 mux 上限 \(VLESSMuxFrame.maxPayload)B")
        }
        let hostText = host.isEmpty ? targetHost : host
        let portValue = port == 0 ? targetPort : port
        guard V2RayAddress.encode(host: hostText, port: portValue) != nil else {
            return DialerError.badConfig("XUDP 目标地址过长")
        }
        session.queue.async {
            guard !self.closed else { return }
            let frame: Data?
            if self.started {
                frame = VLESSMuxFrame.frame(
                    VLESSMuxFrame.Metadata(sessionID: self.sessionID, status: .keep,
                                           option: VLESSMuxFrame.optionData,
                                           network: VLESSMuxFrame.networkUDP,
                                           target: (hostText, portValue)),
                    payload: payload)
            } else {
                self.started = true
                frame = VLESSMuxFrame.frame(
                    VLESSMuxFrame.Metadata(sessionID: self.sessionID, status: .new,
                                           option: VLESSMuxFrame.optionData,
                                           network: VLESSMuxFrame.networkUDP,
                                           target: (hostText, portValue),
                                           globalID: self.globalID),
                    payload: payload)
            }
            guard let frame else { return }
            self.session.write(frame, completion: nil)
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock()
        defer { lock.unlock() }
        guard repliesHead < replies.count else {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
            return nil
        }
        let item = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return item
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        lock.lock()
        guard pushHandler == nil else { lock.unlock(); return false }
        let pending = Array(replies[repliesHead...])
        replies.removeAll(keepingCapacity: false)
        repliesHead = 0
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
        session.queue.async {
            guard !self.closed else { return }
            self.closed = true
            self.lock.lock()
            let q = self.pushQueue
            let h = self.pushHandler
            self.pushQueue = nil
            self.pushHandler = nil
            self.lock.unlock()
            if self.started {
                self.session.sendEnd(sessionID: self.sessionID)
            }
            self.session.removeConsumer(self.sessionID)
            if self.ownsSession { self.session.close() }
            self.semaphore.signal()
            if let q, let h { q.async { h(nil) } }
        }
    }

    // MARK: - VLESSMuxConsumer（会话队列）

    func deliverMuxPayload(_ payload: Data, dest: String?) {
        guard !closed else { return }
        let item = (payload, dest ?? fallbackAddress)
        var pushTarget: (DispatchQueue, @Sendable ((payload: Data, address: String)?) -> Void)?
        lock.lock()
        if let q = pushQueue, let h = pushHandler {
            pushTarget = (q, h)
        } else {
            replies.append(item)
        }
        lock.unlock()
        if let (q, h) = pushTarget {
            q.async { h(item) }
        } else {
            semaphore.signal()
        }
    }

    func deliverMuxEOF() {
        closed = true
        lock.lock()
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.unlock()
        semaphore.signal()
        if let q, let h { q.async { h(nil) } }
    }

    func deliverMuxError(_ error: Error) {
        closed = true
        lock.lock()
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.unlock()
        semaphore.signal()
        if let q, let h { q.async { h(nil) } }
    }
}

/// 一条 mux 上游连接的池子：多个逻辑流共享连接，满了再建一条。
///
/// 键就是拨号器自己的配置（服务器 / 用户 / flow / 传输），所以每个
/// dialer 实例一个池子。空闲连接在 `idleTimeout` 后关闭；底层断开时
/// 这条连接上的流全部收到错误，后续拨号自动建新连接。
final class VLESSMuxPool: @unchecked Sendable {
    struct Stats: Sendable {
        /// 建过多少条上游 mux 连接
        let connectionsCreated: Int
        /// 当前还活着多少条
        let connectionsLive: Int
    }

    private enum Opened {
        case stream(VLESSMuxStream)
        case xudp(VLESSXUDPTransport)
    }

    private enum Kind {
        case stream
        case xudp
    }

    private struct Waiter {
        let kind: Kind
        let host: String
        let port: UInt16
        let callerQueue: DispatchQueue
        let completion: @Sendable (Result<Opened, Error>) -> Void
    }

    private let queue = DispatchQueue(label: "vless.mux.pool")
    private let maxConcurrency: Int
    private let idleTimeout: TimeInterval
    private let dial: (DispatchQueue, @escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void

    private var sessions: [VLESSMuxSession] = []
    private var waiting: [Waiter] = []
    private var waitingHead = 0
    private var dialing = false

    private let statsLock = NSLock()
    private var createdCount = 0
    private var liveCount = 0

    init(maxConcurrency: Int, idleTimeout: TimeInterval,
         dial: @escaping (DispatchQueue, @escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void) {
        self.maxConcurrency = maxConcurrency
        self.idleTimeout = idleTimeout
        self.dial = dial
    }

    func stats() -> Stats {
        statsLock.lock()
        defer { statsLock.unlock() }
        return Stats(connectionsCreated: createdCount, connectionsLive: liveCount)
    }

    func openStream(host: String, port: UInt16, queue callerQueue: DispatchQueue,
                    completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard V2RayAddress.encode(host: host, port: port) != nil else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        enqueue(.stream, host: host, port: port, callerQueue: callerQueue) { result in
            switch result {
            case .success(.stream(let stream)):
                completion(.success(stream))
            case .success(.xudp):
                completion(.failure(DialerError.transport("mux 会话返回了错误的流类型")))
            case .failure(let error):
                completion(.failure(error))
            }
        }
    }

    func openXUDP(host: String, port: UInt16, queue callerQueue: DispatchQueue,
                  completion: @escaping @Sendable (Result<VLESSXUDPTransport, Error>) -> Void) {
        enqueue(.xudp, host: host, port: port, callerQueue: callerQueue) { result in
            switch result {
            case .success(.xudp(let transport)):
                completion(.success(transport))
            case .success(.stream):
                completion(.failure(DialerError.transport("mux 会话返回了错误的流类型")))
            case .failure(let error):
                completion(.failure(error))
            }
        }
    }

    private func enqueue(_ kind: Kind, host: String, port: UInt16,
                         callerQueue: DispatchQueue,
                         completion: @escaping @Sendable (Result<Opened, Error>) -> Void) {
        queue.async {
            self.waiting.append(Waiter(kind: kind, host: host, port: port,
                                       callerQueue: callerQueue, completion: completion))
            self.pump()
        }
    }

    private func pump() {
        // 先塞进已有连接；都满了才需要再拨一条。
        while waitingHead < waiting.count, let session = sessions.first(where: { $0.hasCapacity() }) {
            let waiter = waiting[waitingHead]
            waitingHead += 1
            guard let opened = open(waiter.kind, on: session,
                                    host: waiter.host, port: waiter.port) else {
                waiter.callerQueue.async {
                    waiter.completion(.failure(DialerError.transport("mux 会话分配失败")))
                }
                continue
            }
            waiter.callerQueue.async { waiter.completion(.success(opened)) }
        }
        if waitingHead == waiting.count {
            waiting.removeAll(keepingCapacity: true)
            waitingHead = 0
        } else if waitingHead >= 64 && waitingHead * 2 >= waiting.count {
            waiting.removeFirst(waitingHead)
            waitingHead = 0
        }
        guard waitingHead < waiting.count, !dialing else { return }
        dialing = true
        dial(queue) { result in
            self.queue.async {
                self.dialing = false
                switch result {
                case .success(let inner):
                    let session = VLESSMuxSession(inner: inner, queue: self.queue,
                                                  maxConcurrency: self.maxConcurrency,
                                                  idleTimeout: self.idleTimeout)
                    session.onClosed = { [weak self] closed in
                        guard let self else { return }
                        self.queue.async { self.remove(closed) }
                    }
                    self.sessions.append(session)
                    self.statsLock.lock()
                    self.createdCount += 1
                    self.liveCount += 1
                    self.statsLock.unlock()
                    session.start()
                    self.pump()
                case .failure(let error):
                    let waiters = self.waitingHead < self.waiting.count
                        ? Array(self.waiting[self.waitingHead...])
                        : []
                    self.waiting.removeAll()
                    self.waitingHead = 0
                    for waiter in waiters {
                        waiter.callerQueue.async { waiter.completion(.failure(error)) }
                    }
                }
            }
        }
    }

    private func open(_ kind: Kind, on session: VLESSMuxSession,
                      host: String, port: UInt16) -> Opened? {
        switch kind {
        case .stream:
            return session.openStream(host: host, port: port).map(Opened.stream)
        case .xudp:
            return session.openXUDP(host: host, port: port).map(Opened.xudp)
        }
    }

    /// 在池子队列上调用。
    private func remove(_ session: VLESSMuxSession) {
        sessions.removeAll { $0 === session }
        statsLock.lock()
        liveCount -= 1
        statsLock.unlock()
        // 连接死了可能还有等容量的逻辑流：要么换一条活连接，要么新拨一条。
        pump()
    }

    func closeAll() {
        queue.async { [self] in
            let current = self.sessions
            self.sessions.removeAll()
            self.statsLock.lock()
            self.liveCount = 0
            self.statsLock.unlock()
            let err = DialerError.transport("network reset")
            let waiters = self.waitingHead < self.waiting.count
                ? Array(self.waiting[self.waitingHead...])
                : []
            self.waiting.removeAll()
            self.waitingHead = 0
            for waiter in waiters {
                waiter.callerQueue.async { waiter.completion(.failure(err)) }
            }
            for s in current { s.close() }
        }
    }

}
