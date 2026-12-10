import Foundation

/// HTTP/3（RFC 9114）客户端层，构建在 `SwiftQUICConnection` 之上。
///
/// 范围刻意限制在 MASQUE 需要的部分：
///   - 客户端控制流（单向流类型 0x00）+ SETTINGS；
///   - QPACK 编码器/解码器单向流（0x02 / 0x03）：只声明静态表，
///     不做动态表与阻塞流；
///   - 请求流上的 HEADERS + DATA；
///   - 服务端控制流上的 SETTINGS / GOAWAY；
///   - SETTINGS_H3_DATAGRAM 协商后的 HTTP Datagram（RFC 9297 §2，
///     载荷 = Quarter Stream ID + 应用数据）。
///
/// 不实现：PUSH_PROMISE、优先级、WebTransport、动态 QPACK 表。
enum HTTP3Error: Error, LocalizedError, CustomStringConvertible {
    case protocolViolation(String)
    case streamClosed(String)
    case unsupported(String)

    var description: String {
        switch self {
        case .protocolViolation(let message): return "HTTP/3 协议错误：\(message)"
        case .streamClosed(let message): return "HTTP/3 流已关闭：\(message)"
        case .unsupported(let message): return "HTTP/3 不支持：\(message)"
        }
    }

    var errorDescription: String? { description }
}

enum HTTP3FrameType: UInt64 {
    case data = 0x00
    case headers = 0x01
    case cancelPush = 0x03
    case settings = 0x04
    case pushPromise = 0x05
    case goaway = 0x07
    case maxPushID = 0x0d
}

enum HTTP3SettingsID: UInt64 {
    case qpackMaxTableCapacity = 0x01
    case maxFieldSectionSize = 0x06
    case qpackBlockedStreams = 0x07
    case enableConnectProtocol = 0x08
    case h3Datagram = 0x33
}

@inline(__always)
func http3VarintLength(_ value: UInt64) -> Int {
    if value < (1 << 6) { return 1 }
    if value < (1 << 14) { return 2 }
    if value < (1 << 30) { return 4 }
    return 8
}

/// QUIC varint 无分配写入 Data。
@inline(__always)
func http3AppendVarint(_ value: UInt64, to data: inout Data) {
    if value < (1 << 6) {
        data.append(UInt8(value))
    } else if value < (1 << 14) {
        var buf: (UInt8, UInt8) = (
            0x40 | UInt8(value >> 8),
            UInt8(value & 0xff)
        )
        withUnsafeBytes(of: &buf) { data.append(contentsOf: $0) }
    } else if value < (1 << 30) {
        var buf: (UInt8, UInt8, UInt8, UInt8) = (
            0x80 | UInt8(value >> 24),
            UInt8((value >> 16) & 0xff),
            UInt8((value >> 8) & 0xff),
            UInt8(value & 0xff)
        )
        withUnsafeBytes(of: &buf) { data.append(contentsOf: $0) }
    } else {
        var buf: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0xc0 | UInt8((value >> 56) & 0x3f),
            UInt8((value >> 48) & 0xff),
            UInt8((value >> 40) & 0xff),
            UInt8((value >> 32) & 0xff),
            UInt8((value >> 24) & 0xff),
            UInt8((value >> 16) & 0xff),
            UInt8((value >> 8) & 0xff),
            UInt8(value & 0xff)
        )
        withUnsafeBytes(of: &buf) { data.append(contentsOf: $0) }
    }
}

enum HTTP3UnidirectionalStreamType: UInt64 {
    case control = 0x00
    case push = 0x01
    case qpackEncoder = 0x02
    case qpackDecoder = 0x03
}

/// H3 的帧解析器。DATA 帧按到达分块直接交出（转发层不需要等整帧），
/// 其它帧收齐后交出；单帧上限 1 MiB。
struct HTTP3FrameParser {
    enum Event {
        case headers(Data)
        case settings(Data)
        case goaway(UInt64)
        case data(Data)
        case pushPromise(Data)
        case ignored(UInt64)
    }

    private static let maxControlFrameSize = 1 << 20

    private var buffer = Data()
    private var offset = 0
    private var currentType: UInt64?
    private var currentRemaining: UInt64 = 0
    private var collected = Data()

    mutating func append(_ data: Data) {
        guard !data.isEmpty else { return }
        if offset == buffer.count {
            buffer = data
            offset = 0
        } else {
            buffer.append(data)
        }
    }

    mutating func next() throws -> Event? {
        while true {
            if let type = currentType {
                if currentRemaining == 0 {
                    currentType = nil
                    let payload = collected
                    collected = Data()
                    compact()
                    switch type {
                    case HTTP3FrameType.data.rawValue: return .data(payload)
                    case HTTP3FrameType.headers.rawValue: return .headers(payload)
                    case HTTP3FrameType.settings.rawValue: return .settings(payload)
                    case HTTP3FrameType.goaway.rawValue:
                        var reader = QUICReader([UInt8](payload))
                        let streamID = try reader.readVarint()
                        guard reader.isAtEnd else {
                            throw HTTP3Error.protocolViolation(
                                "GOAWAY 有多余字节")
                        }
                        return .goaway(streamID)
                    case HTTP3FrameType.pushPromise.rawValue:
                        return .pushPromise(payload)
                    default: return .ignored(type)
                    }
                }
                let available = buffer.count - offset
                if available == 0 { compact(); return nil }
                let take = min(available, Int(clamping: currentRemaining))
                if type == HTTP3FrameType.data.rawValue {
                    if offset == 0 && take == buffer.count {
                        let whole = buffer
                        buffer = Data()
                        currentRemaining -= UInt64(take)
                        return .data(whole)
                    }
                    let start = buffer.startIndex + offset
                    let chunk = Data(buffer[start..<(start + take)])
                    offset += take
                    currentRemaining -= UInt64(take)
                    compact()
                    return .data(chunk)
                }
                let start = buffer.startIndex + offset
                collected.append(buffer[start..<(start + take)])
                offset += take
                currentRemaining -= UInt64(take)
                if collected.count > HTTP3FrameParser.maxControlFrameSize {
                    throw HTTP3Error.protocolViolation("控制帧超过 1 MiB")
                }
                compact()
                continue
            }

            let available = buffer.count - offset
            guard available > 0 else { compact(); return nil }
            guard let (type, typeLength) = Self.varint(buffer, at: offset),
                  let (length, lengthLength) = Self.varint(
                    buffer, at: offset + typeLength)
            else { compact(); return nil }
            offset += typeLength + lengthLength
            currentType = type
            currentRemaining = length
            collected = Data()
        }
    }

    private mutating func compact() {
        if offset == buffer.count {
            if !buffer.isEmpty {
                buffer = Data()
                offset = 0
            }
        } else if offset >= 65536 && offset * 2 >= buffer.count {
            buffer.removeFirst(offset)
            offset = 0
        }
    }

    /// 只读 varint；不完整时返回 nil，不消耗字节。
    static func varint(_ data: Data, at position: Int) -> (UInt64, Int)? {
        guard position < data.count else { return nil }
        let first = data[data.startIndex + position]
        let length = 1 << Int(first >> 6)
        guard position + length <= data.count else { return nil }
        var value = UInt64(first & 0x3f)
        for index in 1..<length {
            value = (value << 8) | UInt64(data[data.startIndex + position + index])
        }
        return (value, length)
    }
}

/// QPACK 字段段上限（与我们 SETTINGS 里声明的一致）。
let http3MaxFieldSectionSize: UInt64 = 64 * 1024

/// 一条 HTTP/3 请求流。HEADERS 立即发出，之后可以写 DATA 或发 H3 datagram。
final class HTTP3Request: @unchecked Sendable {
    let streamID: UInt64
    let stream: SwiftQUICStream

    let queue: DispatchQueue
    private weak var client: HTTP3Client?
    private var parser = HTTP3FrameParser()
    private var sendFinished = false
    private var cancelled = false
    private var finished = false
    private var completed = false
    private var failureDeliveredNow = false
    private var receivePending = false
    private var datagramOverhead: Int

    private enum BufferedEvent {
        case headers([(String, String)])
        case body(Data)
        case datagram(Data)
        case finish
        case failure(Error)
    }

    private var installed = false
    private var buffered: [BufferedEvent] = []
    private var onHeaders: (([(String, String)]) -> Void)?
    private var onBody: ((Data) -> Void)?
    private var onDatagram: ((Data) -> Void)?
    private var onFailure: ((Error) -> Void)?
    private var onFinish: (() -> Void)?

    /// 单个 H3 datagram 能承载的应用数据上限（已扣掉 Quarter Stream ID）。
    /// 0 表示对端没有协商 H3_DATAGRAM 或 QUIC DATAGRAM 不可用。
    let maxDatagramPayload: Int

    init(client: HTTP3Client, stream: SwiftQUICStream, queue: DispatchQueue,
         maxDatagramPayload: Int, datagramOverhead: Int) {
        self.client = client
        self.stream = stream
        self.streamID = stream.id
        self.queue = queue
        self.maxDatagramPayload = maxDatagramPayload
        self.datagramOverhead = datagramOverhead
    }

    /// 安装响应处理器；安装之前到达的事件按顺序缓存。
    func install(onHeaders: @escaping ([(String, String)]) -> Void,
                 onBody: @escaping (Data) -> Void,
                 onDatagram: @escaping (Data) -> Void,
                 onFailure: @escaping (Error) -> Void,
                 onFinish: @escaping () -> Void) {
        queue.async {
            guard !self.installed, !self.cancelled else { return }
            self.onHeaders = onHeaders
            self.onBody = onBody
            self.onDatagram = onDatagram
            self.onFailure = onFailure
            self.onFinish = onFinish
            self.installed = true
            masqueLog("H3 请求流 \(self.streamID) 安装处理器 buffered=\(self.buffered.count)")
            let events = self.buffered
            self.buffered.removeAll()
            for event in events { self.dispatch(event) }
        }
    }

    private func emit(_ event: BufferedEvent) {
        if installed {
            dispatch(event)
        } else {
            buffered.append(event)
        }
    }

    private func dispatch(_ event: BufferedEvent) {
        guard !cancelled else { return }
        switch event {
        case .headers(let fields): onHeaders?(fields)
        case .body(let data): onBody?(data)
        case .datagram(let payload): onDatagram?(payload)
        case .finish:
            guard !finished else { return }
            finished = true
            onFinish?()
            client?.removeRequest(self)
        case .failure(let error):
            guard !failureDeliveredNow else { return }
            failureDeliveredNow = true
            onFailure?(error)
            client?.removeRequest(self)
        }
    }

    // MARK: - 发送

    func sendBody(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            guard !self.cancelled else {
                completion(HTTP3Error.streamClosed("流已取消"))
                return
            }
            guard !self.sendFinished else {
                completion(HTTP3Error.protocolViolation("写侧已关闭"))
                return
            }
            guard !data.isEmpty else {
                completion(nil)
                return
            }
            var frame = Data(capacity: 1 + http3VarintLength(UInt64(data.count)) + data.count)
            http3AppendVarint(HTTP3FrameType.data.rawValue, to: &frame)
            http3AppendVarint(UInt64(data.count), to: &frame)
            frame.append(data)
            masqueLog("H3 发送 DATA stream=\(self.streamID) \(data.count)B")
            self.stream.send(frame) { error in
                masqueLog("H3 DATA stream=\(self.streamID) 发送完成 error=\(String(describing: error))")
                completion(error)
            }
        }
    }

    /// 尝试发一个 H3 datagram；回调参数表示是否真的走了 datagram
    /// （false 时调用方应改走 capsule，CONNECT-IP 则应报协议错误）。
    func trySendDatagram(_ payload: Data,
                         completion: @escaping (Bool) -> Void) {
        queue.async {
            guard !self.cancelled, self.maxDatagramPayload > 0,
                  !payload.isEmpty,
                  payload.count <= self.maxDatagramPayload,
                  let client = self.client,
                  client.sendDatagramOnQueue(streamID: self.streamID,
                                             payload: payload,
                                             overhead: self.datagramOverhead)
            else {
                completion(false)
                return
            }
            completion(true)
        }
    }

    /// CONNECT-IP 专用单次封装发送路径：将 Quarter Stream ID + Context ID(0) + IP 包
    /// 合并到一次 Data 分配中直接入队发送，消除额外中间缓冲拷贝。
    func trySendIPDatagram(_ ipPacket: Data,
                           completion: @escaping (Bool) -> Void) {
        queue.async {
            guard !self.cancelled, self.maxDatagramPayload > 0,
                  !ipPacket.isEmpty,
                  ipPacket.count + 1 <= self.maxDatagramPayload,
                  let client = self.client,
                  client.sendIPDatagramOnQueue(streamID: self.streamID,
                                               ipPacket: ipPacket,
                                               overhead: self.datagramOverhead)
            else {
                completion(false)
                return
            }
            completion(true)
        }
    }

    /// CONNECT-IP 批量发送：单次 queue.async 将整批 IP 包封装并交由 QUIC 批量发包（sendmsg_x）。
    func trySendIPDatagrams(_ ipPackets: [Data]) {
        guard !ipPackets.isEmpty else { return }
        queue.async {
            guard !self.cancelled, self.maxDatagramPayload > 0,
                  let client = self.client else { return }
            client.sendIPDatagramsOnQueue(streamID: self.streamID,
                                          ipPackets: ipPackets,
                                          overhead: self.datagramOverhead)
        }
    }

    func finishSend() {
        queue.async {
            guard !self.sendFinished, !self.cancelled else { return }
            self.sendFinished = true
            self.stream.finishSend()
        }
    }

    func cancel() {
        queue.async {
            guard !self.cancelled else { return }
            self.cancelled = true
            self.installed = false
            self.buffered.removeAll()
            self.onHeaders = nil
            self.onBody = nil
            self.onDatagram = nil
            self.onFailure = nil
            self.onFinish = nil
            self.stream.cancel()
            self.client?.removeRequest(self)
        }
    }

    // MARK: - 接收

    /// 由 client 在发出 HEADERS 后调用：开始读响应。
    func startReceiving() {
        queue.async {
            self.stream.onFailure = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.deliverFailure(error) }
            }
            self.pumpReceive()
        }
    }

    private func pumpReceive() {
        guard !cancelled, !completed, !receivePending else { return }
        receivePending = true
        stream.receive(maximumLength: 262_144) { [weak self] data, eof, error in
            guard let self else { return }
            self.queue.async {
                self.receivePending = false
                self.handleReceive(data: data, eof: eof, error: error)
            }
        }
    }

    private func handleReceive(data: Data?, eof: Bool, error: Error?) {
        if let error {
            deliverFailure(error)
            return
        }
        if let data, !data.isEmpty {
            parser.append(data)
            do {
                while let event = try parser.next() {
                    guard !cancelled else { return }
                    switch event {
                    case .headers(let block):
                        do {
                            let fields = try QPACKDecoder.decode(block)
                            masqueLog("H3 响应头 stream=\(self.streamID) \(fields)")
                            self.emit(.headers(fields))
                        } catch {
                            deliverFailure(HTTP3Error.protocolViolation(
                                "响应头 QPACK 解码失败：\(error)"))
                            return
                        }
                    case .data(let chunk):
                        masqueLog("H3 DATA stream=\(self.streamID) \(chunk.count)B")
                        self.emit(.body(chunk))
                    case .pushPromise:
                        // 本端从未在控制流上发送 MAX_PUSH_ID 帧（encodeSettings
                        // 不广告、bootstrap 也不发），服务端推送属于未协商能力：
                        // RFC 9114 §4.1/§6.1 要求按连接错误 H3_FRAME_UNEXPECTED
                        // (0x105) 终结整条连接，不能只失败当前请求流。
                        client?.failOnQueue(HTTP3Error.protocolViolation(
                            "未协商 MAX_PUSH_ID 时收到 PUSH_PROMISE"
                                + "（H3_FRAME_UNEXPECTED 0x105）"))
                        return
                    case .ignored:
                        break
                    case .settings, .goaway:
                        // 请求流上不该出现控制帧。
                        deliverFailure(HTTP3Error.protocolViolation(
                            "请求流上出现控制帧"))
                        return
                    }
                }
            } catch {
                deliverFailure(error)
                return
            }
        }
        if eof {
            masqueLog("H3 流 EOF stream=\(self.streamID)")
            self.emit(.finish)
            return
        }
        pumpReceive()
    }

    fileprivate func deliverDatagram(_ payload: Data) {
        guard !cancelled, !completed, !payload.isEmpty else { return }
        self.emit(.datagram(payload))
    }

    fileprivate func connectionFailed(_ error: Error) {
        deliverFailure(error)
    }

    private func deliverFailure(_ error: Error) {
        guard !completed, !cancelled else { return }
        completed = true
        self.emit(.failure(error))
        client?.removeRequest(self)
    }
}

/// 服务端控制流（单向流类型 0x00）的读取器：第一帧必须是 SETTINGS，
/// 之后只处理 GOAWAY。
private final class HTTP3ControlStreamReader {
    private weak var client: HTTP3Client?
    private let stream: SwiftQUICStream
    private let queue: DispatchQueue
    private var parser = HTTP3FrameParser()
    private var sawSettings = false

    init(client: HTTP3Client, stream: SwiftQUICStream, queue: DispatchQueue) {
        self.client = client
        self.stream = stream
        self.queue = queue
    }

    func start(initial: Data) {
        parser.append(initial)
        // 第一个 STREAM 块里已经带了 SETTINGS，先就地解析，再等后续数据。
        if !process() { return }
        pump()
    }

    /// 返回 false 表示这一轮已经失败并通知了连接。
    private func process() -> Bool {
        do {
            while let event = try parser.next() {
                if !handle(event) { return false }
            }
        } catch {
            client?.failOnQueue(error)
            return false
        }
        return true
    }

    private func pump() {
        // 这里必须强引用 self：控制流读取器没有被 client 的字典持有，
        // 弱引用会让它在第一次 receive 返回后就释放。
        stream.receive(maximumLength: 262_144) { [self] data, eof, error in
            self.queue.async {
                guard let client = self.client else { return }
                masqueLog("H3 控制流 id=\(self.stream.id) recv=\(data?.count ?? -1) "
                    + "eof=\(eof) error=\(String(describing: error))")
                if let error {
                    if case QUICError.closed = error { return }
                    client.failOnQueue(error)
                    return
                }
                if let data { self.parser.append(data) }
                if !self.process() { return }
                if !self.sawSettings && eof {
                    client.failOnQueue(HTTP3Error.protocolViolation(
                        "控制流在 SETTINGS 之前结束"))
                    return
                }
                if !eof { self.pump() }
            }
        }
    }

    private func handle(_ event: HTTP3FrameParser.Event) -> Bool {
        guard let client else { return false }
        switch event {
        case .settings(let payload):
            guard !sawSettings else {
                client.failOnQueue(HTTP3Error.protocolViolation(
                    "控制流出现第二个 SETTINGS"))
                return false
            }
            sawSettings = true
            do {
                try client.applyPeerSettings(payload)
            } catch {
                client.failOnQueue(error)
                return false
            }
            return true
        case .goaway(let streamID):
            // RFC 9114 §7.3：收到 GOAWAY 后不得再开 ≥ 该 ID 的新流；
            // 已有流继续，排空后由 client 关连接。ID 增大为连接错误。
            return client.noteGoaway(streamID)
        case .data:
            // RFC 9114 §6.1：控制流上只允许控制帧，DATA 是连接错误
            // H3_FRAME_UNEXPECTED (0x105)，不能放行当作请求体。
            client.failOnQueue(HTTP3Error.protocolViolation(
                "控制流上收到 DATA 帧（H3_FRAME_UNEXPECTED 0x105）"))
            return false
        case .headers:
            client.failOnQueue(HTTP3Error.protocolViolation(
                "控制流上收到 HEADERS 帧（H3_FRAME_UNEXPECTED 0x105）"))
            return false
        case .pushPromise:
            // PUSH_PROMISE 只能出现在请求流上且须先协商 MAX_PUSH_ID；
            // 控制流上同样是 H3_FRAME_UNEXPECTED (0x105)。
            client.failOnQueue(HTTP3Error.protocolViolation(
                "控制流上收到 PUSH_PROMISE 帧（H3_FRAME_UNEXPECTED 0x105）"))
            return false
        case .ignored:
            return true
        }
    }
}

/// HTTP/3 客户端：管理控制流/QPACK 流、服务端 SETTINGS、请求流与 datagram。
final class HTTP3Client: @unchecked Sendable {
    private let connection: SwiftQUICConnection
    private let queue: DispatchQueue
    private var datagram: SwiftQUICDatagramTransport?

    private var requests: [UInt64: HTTP3Request] = [:]
    /// 服务端 GOAWAY 声明的最大可接受流 ID；非 nil 后拒绝开启 > 该值的新请求流。
    private var goawayID: UInt64?
    /// 本客户端下一个双向流 ID（从 0 起、步长 4；控制/QPACK 流是单向流不占此计数），
    /// 供 GOAWAY 门控在开流前预判而非开出后再取消。
    private var nextRequestStreamID: UInt64 = 0
    private var peerSettings: [UInt64: UInt64] = [:]
    private var peerSettingsReceived = false
    private var started = false
    private var ready = false
    private var failed: Error?
    private var closing = false
    private var settingsTimeout: DispatchWorkItem?
    private var startCompletions: [(Error?) -> Void] = []

    /// 连接级失败（握手失败、SETTINGS 超时、QUIC 关闭）。只回调一次。
    var onFailure: ((Error) -> Void)?

    /// 服务端 SETTINGS 里协商到的 H3_DATAGRAM。
    private var supportsH3Datagram: Bool {
        peerSettings[HTTP3SettingsID.h3Datagram.rawValue] == 1
    }

    /// datagram 载荷上限（含 Quarter Stream ID 之前的净载荷上限）。
    private var datagramPayloadLimit: Int {
        min(connection.datagramPayloadLimit, HTTP3Client.maxFramedDatagramSize)
    }

    /// RFC 9297 的 H3 datagram 不能分片；外层 maxDatagramSize=1420 时
    /// datagramPayloadLimit 为 1320B，可单帧直出完整 1280B IPv4/IPv6 包。
    private static let maxFramedDatagramSize = 1320

    init(connection: SwiftQUICConnection) {
        self.connection = connection
        self.queue = connection.queue
    }

    /// 启动 QUIC + H3；completion 在收到服务端 SETTINGS（H3 就绪）后执行。
    func start(completion: @escaping (Error?) -> Void) {
        queue.async {
            if let failed = self.failed { completion(failed); return }
            if self.ready { completion(nil); return }
            self.startCompletions.append(completion)
            guard !self.started else { return }
            self.started = true
            self.connection.onPeerStream = { [weak self] stream in
                guard let self else { return }
                self.queue.async { self.handlePeerStream(stream) }
            }
            self.connection.onStateChange = { [weak self] state in
                guard let self else { return }
                if case .closed = state {
                    self.queue.async {
                        self.failOnQueue(HTTP3Error.streamClosed("QUIC 连接已关闭"))
                    }
                }
            }
            masqueLog("H3 启动 QUIC \(self.connection.host):\(self.connection.port)")
            self.connection.start { result in
                // SwiftQUICConnection 的 start completion 在连接队列上执行。
                switch result {
                case .failure(let error):
                    masqueLog("H3 QUIC 启动失败: \(error)")
                    self.failOnQueue(error)
                case .success:
                    masqueLog("H3 QUIC 握手完成")
                    self.bootstrap()
                }
            }
        }
    }

    private func bootstrap() {
        guard !closing, failed == nil else { return }
        let control = connection.openUnidirectionalStream()
        var prefix = Data()
        http3AppendVarint(HTTP3UnidirectionalStreamType.control.rawValue,
                          to: &prefix)
        prefix.append(encodeSettings())
        masqueLog("H3 控制流 id=\(control.id) SETTINGS=\(prefix.count)B "
            + "quicDatagram=\(connection.datagramPayloadLimit)")
        control.send(prefix) { [weak self] error in
            guard let self, let error else { return }
            self.queue.async { self.failOnQueue(error) }
        }
        // QPACK 编解码流：只声明静态表，不写任何指令，但必须打开。
        for type in [HTTP3UnidirectionalStreamType.qpackEncoder,
                     HTTP3UnidirectionalStreamType.qpackDecoder] {
            let stream = connection.openUnidirectionalStream()
            var prefix = Data()
            http3AppendVarint(type.rawValue, to: &prefix)
            stream.send(prefix) { _ in }
        }
        if connection.datagramPayloadLimit > 0 {
            datagram = connection.openDatagramTransport()
            pumpDatagrams()
        }
        let timeout = DispatchWorkItem { [weak self] in
            guard let self, !self.peerSettingsReceived, !self.closing else {
                return
            }
            self.failOnQueue(HTTP3Error.protocolViolation(
                "服务端 SETTINGS 超时（10 秒）"))
        }
        settingsTimeout = timeout
        queue.asyncAfter(deadline: .now() + 10, execute: timeout)
    }

    private func encodeSettings() -> Data {
        var payload = Data()
        func add(_ id: HTTP3SettingsID, _ value: UInt64) {
            http3AppendVarint(id.rawValue, to: &payload)
            http3AppendVarint(value, to: &payload)
        }
        add(.qpackMaxTableCapacity, 0)
        add(.qpackBlockedStreams, 0)
        add(.maxFieldSectionSize, http3MaxFieldSectionSize)
        if connection.datagramPayloadLimit > 0 { add(.h3Datagram, 1) }
        var frame = Data()
        http3AppendVarint(HTTP3FrameType.settings.rawValue, to: &frame)
        http3AppendVarint(UInt64(payload.count), to: &frame)
        frame.append(payload)
        return frame
    }

    /// H3 就绪后打开一条请求流；`headers` 是 QPACK 字段段的原始顺序。
    func openRequest(headers: [(String, String)],
                     completion: @escaping (Result<HTTP3Request, Error>) -> Void) {
        queue.async {
            if let failed = self.failed {
                completion(.failure(failed))
                return
            }
            guard self.ready else {
                completion(.failure(HTTP3Error.streamClosed("H3 尚未就绪")))
                return
            }
            self.createRequest(headers: headers, completion: completion)
        }
    }

    private func createRequest(headers: [(String, String)],
                               completion: @escaping (Result<HTTP3Request, Error>) -> Void) {
        if let goawayID, nextRequestStreamID > goawayID {
            completion(.failure(HTTP3Error.streamClosed(
                "服务端已 GOAWAY（id=\(goawayID)），拒绝新请求流")))
            return
        }
        let stream = connection.openStream()
        nextRequestStreamID = stream.id + 4
        let qsid = UInt64(stream.id / 4)
        let overhead = QUICVarint.length(qsid)
        let limit = datagramPayloadLimit
        let canDatagram = supportsH3Datagram && limit > 0
        let request = HTTP3Request(
            client: self, stream: stream, queue: queue,
            maxDatagramPayload: canDatagram ? max(0, limit - overhead) : 0,
            datagramOverhead: overhead)
        requests[stream.id] = request
        masqueLog("H3 请求流 id=\(stream.id) headers=\(headers) "
            + "maxDatagram=\(request.maxDatagramPayload)")

        var frame = Data()
        http3AppendVarint(HTTP3FrameType.headers.rawValue, to: &frame)
        let block = QPACKEncoder.fieldSection(headers)
        http3AppendVarint(UInt64(block.count), to: &frame)
        frame.append(block)
        request.startReceiving()
        stream.send(frame) { [weak self] error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    request.connectionFailed(error)
                    completion(.failure(error))
                } else {
                    masqueLog("H3 请求流 \(stream.id) HEADERS 已入队")
                    completion(.success(request))
                }
            }
        }
    }

    // MARK: - 服务端单向流

    private func handlePeerStream(_ stream: SwiftQUICStream) {
        masqueLog("H3 对端流 id=\(stream.id)")
        guard !closing else {
            stream.cancel()
            return
        }
        // 服务端双向流只有 PUSH（需要 MAX_PUSH_ID），本实现不支持。
        guard stream.id % 4 == 3 else {
            stream.cancel()
            return
        }
        readPeerStreamType(stream, buffer: Data())
    }

    private func readPeerStreamType(_ stream: SwiftQUICStream, buffer: Data) {
        var accumulator = buffer
        stream.receive(maximumLength: 4096) { [weak self] data, eof, error in
            guard let self else { return }
            self.queue.async {
                masqueLog("H3 流类型 id=\(stream.id) recv=\(data?.count ?? -1) "
                    + "eof=\(eof) error=\(String(describing: error))")
                if let error {
                    if case QUICError.closed = error { return }
                    self.failOnQueue(error)
                    return
                }
                if let data { accumulator.append(data) }
                guard let (type, used) = HTTP3FrameParser.varint(
                    accumulator, at: 0) else {
                    if !eof {
                        self.readPeerStreamType(stream, buffer: accumulator)
                    }
                    return
                }
                let rest = accumulator.subdata(in: used..<accumulator.count)
                masqueLog("H3 对端流 id=\(stream.id) type=\(type)")
                switch type {
                case HTTP3UnidirectionalStreamType.control.rawValue:
                    HTTP3ControlStreamReader(client: self, stream: stream,
                                             queue: self.queue)
                        .start(initial: rest)
                default:
                    // QPACK encoder/decoder、PUSH 与未知（含 GREASE）单向流：
                    // 本实现不做动态表，指令直接丢弃。
                    self.drainPeerStream(stream)
                }
            }
        }
    }

    private func drainPeerStream(_ stream: SwiftQUICStream) {
        stream.receive(maximumLength: 65536) { [weak self] _, eof, error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    if case QUICError.closed = error { return }
                    self.failOnQueue(error)
                    return
                }
                if !eof { self.drainPeerStream(stream) }
            }
        }
    }

    // MARK: - 设置与 datagram

    fileprivate func applyPeerSettings(_ payload: Data) throws {
        var reader = QUICReader([UInt8](payload))
        var settings: [UInt64: UInt64] = [:]
        while !reader.isAtEnd {
            let id = try reader.readVarint()
            let value = try reader.readVarint()
            if settings[id] != nil {
                throw HTTP3Error.protocolViolation("SETTINGS 标识 \(id) 重复")
            }
            settings[id] = value
        }
        masqueLog("H3 服务端 SETTINGS \(settings)")
        peerSettings = settings
        peerSettingsReceived = true
        settingsTimeout?.cancel()
        settingsTimeout = nil
        ready = true
        let completions = startCompletions
        startCompletions.removeAll()
        for completion in completions { completion(nil) }
    }

    /// 在连接队列上把 datagram 交给 QUIC 层；返回 false 表示装不下/未协商。
    fileprivate func sendDatagramOnQueue(streamID: UInt64, payload: Data,
                                         overhead: Int) -> Bool {
        guard supportsH3Datagram, let datagram else { return false }
        guard payload.count + overhead <= datagramPayloadLimit else {
            return false
        }
        var frame = Data(capacity: overhead + payload.count)
        http3AppendVarint(streamID / 4, to: &frame)
        frame.append(payload)
        datagram.send(frame) { _ in }
        return true
    }

    /// 在连接队列上直接封装 Quarter Stream ID + Context ID(0) + IP 包并发送。
    fileprivate func sendIPDatagramOnQueue(streamID: UInt64, ipPacket: Data,
                                           overhead: Int) -> Bool {
        guard supportsH3Datagram, let datagram else { return false }
        guard ipPacket.count + 1 + overhead <= datagramPayloadLimit else {
            return false
        }
        var frame = Data(capacity: overhead + 1 + ipPacket.count)
        http3AppendVarint(streamID / 4, to: &frame)
        frame.append(0)
        frame.append(ipPacket)
        datagram.send(frame) { _ in }
        return true
    }

    /// 批量封装并发送 CONNECT-IP datagram，整批只触发一次 QUIC sendPending() / sendmsg_x。
    fileprivate func sendIPDatagramsOnQueue(streamID: UInt64, ipPackets: [Data],
                                            overhead: Int) {
        guard supportsH3Datagram, let datagram else { return }
        let limit = datagramPayloadLimit
        var qsidBytes: [UInt8] = []
        QUICVarint.append(streamID / 4, to: &qsidBytes)
        qsidBytes.append(0)  // Context ID 0 = IP 载荷
        let prefixLen = qsidBytes.count
        var frames: [Data] = []
        frames.reserveCapacity(ipPackets.count)
        for ipPacket in ipPackets {
            guard !ipPacket.isEmpty, ipPacket.count + prefixLen <= limit else { continue }
            var frame = Data(capacity: prefixLen + ipPacket.count)
            frame.append(contentsOf: qsidBytes)
            frame.append(ipPacket)
            frames.append(frame)
        }
        if !frames.isEmpty {
            datagram.sendBatch(frames)
        }
    }

    private func pumpDatagrams() {
        guard let datagram, !closing else { return }
        datagram.setHandler(
            onDatagram: { [weak self] data in
                guard let self, !self.closing else { return }
                self.handleDatagram(data)
            },
            onError: { [weak self] error in
                guard let self else { return }
                if case QUICError.closed = error { return }
                self.failOnQueue(error)
            })
    }

    private func handleDatagram(_ data: Data) {
        guard let (qsid, used) = HTTP3FrameParser.varint(data, at: 0) else {
            return
        }
        guard let request = requests[qsid * 4] else { return }
        request.deliverDatagram(data.dropFirst(used))
    }

    /// 控制流收到 GOAWAY 时调用（已在连接队列上）：记录门槛、拒绝后续新流；
    /// 已无在途请求时直接排空关连接。返回 false 表示协议违例（ID 增大），
    /// 调用方应停止继续处理控制流。
    fileprivate func noteGoaway(_ id: UInt64) -> Bool {
        // GOAWAY 的流 ID 必须是客户端双向流（%4==0），否则 H3_ID_ERROR（quic-go 同）。
        guard id % 4 == 0 else {
            failOnQueue(HTTP3Error.protocolViolation("GOAWAY 流 ID 非客户端双向流：\(id)"))
            return false
        }
        if let current = goawayID, id > current {
            failOnQueue(HTTP3Error.protocolViolation(
                "GOAWAY 流 ID 增大（\(current) → \(id)）"))
            return false
        }
        goawayID = id
        masqueLog("H3 收到 GOAWAY id=\(id)，停止开启新请求流（在途 \(requests.count) 条）")
        if requests.isEmpty {
            close()
        }
        return true
    }

    fileprivate func removeRequest(_ request: HTTP3Request) {
        requests.removeValue(forKey: request.streamID)
        // GOAWAY 排空完成：最后一条请求结束即关连接，迁移到新连接。
        if goawayID != nil, requests.isEmpty, !closing, failed == nil {
            close()
        }
    }

    fileprivate func failOnQueue(_ error: Error) {
        masqueLog("H3 失败: \(error)")
        guard failed == nil else { return }
        let failureHandler = onFailure
        onFailure = nil
        failed = error
        settingsTimeout?.cancel()
        settingsTimeout = nil
        let pendingCompletions = startCompletions
        startCompletions.removeAll()
        for completion in pendingCompletions { completion(error) }
        let snapshot = Array(requests.values)
        requests.removeAll()
        for request in snapshot { request.connectionFailed(error) }
        failureHandler?(error)
    }


    func close() {
        queue.async {
            guard !self.closing else { return }
            self.closing = true
            self.settingsTimeout?.cancel()
            self.settingsTimeout = nil
            self.datagram?.close()
            self.datagram = nil
            self.connection.close()
        }
    }
}
