import Foundation
import FlameShared

/// 错误的可读文本：去掉 `DialerError` 自带的「连接失败：」等前缀，避免
/// 多层包装后出现 `sing-mux 读失败：连接失败：transport(...)` 这种嵌套。
func singMuxErrorText(_ error: Error) -> String {
    switch error {
    case DialerError.badConfig(let text),
         DialerError.transport(let text),
         DialerError.rejected(let text):
        return text
    default:
        return error.localizedDescription
    }
}

// MARK: - sing-mux 客户端（mihomo `smux` / sing-box `multiplex`）
//
// 协议依据（mihomo v1.19.34 / sing-box v1.14.4 的依赖源码）：
//
//   - mihomo `adapter/outbound/singmux.go`：`smux` 是 BaseOption 上的通用
//     出站包装器，用 `github.com/metacubex/sing-mux` 的 Client 把任意代理
//     适配器包成多路复用出站；每个逻辑连接 = 一条 smux stream。
//   - `github.com/metacubex/sing-mux`（v0.3.12）`client.go`：会话通过
//     `Dialer.DialContext("tcp", sp.mux.sing-box.arpa:444)` 建在底层出站上，
//     也就是说**每条 smux session 是一条普通的 VLESS TCP 连接，目标固定为
//     `sp.mux.sing-box.arpa:444`**；服务端（sing-box `common/mux/router.go`）
//     认出这个目标后把连接交给 smux 服务，而不是真的去 dial 它。
//   - `protocol.go`：会话首部（客户端发）：
//
//         version(1) | protocol(1) [| padding(1) | paddingLen(u16 BE) | padding]
//
//     version=0 不带 padding 字段；version=1 时后面跟 padding 标志，
//     padding=true 时再跟 u16 长度与随机填充。protocol：smux=0、yamux=1、
//     h2mux=2（本实现只实现 smux）。
//   - 每条 stream 的首部（写目标地址，sing-mux 自己的 StreamRequest）：
//
//         flags(u16 BE) | ATYP + ADDR + PORT（SOCKS5 地址格式）
//
//     flags：bit0=UDP、bit1=packetAddr；TCP 为 0。服务端读完后 dial 目标。
//   - 每条 stream 的响应（服务端在第一次向该 stream 写数据前发）：
//
//         status(1)  0=成功；1=失败（后面跟 Go varint 长度的错误文本）
//
//   - 帧层就是 xtaci/smux v1（`frame.go`）：
//
//         ver(1) | cmd(1) | length(u16 LE) | streamID(u32 LE) | payload
//
//     cmd：0=SYN、1=FIN、2=PSH、3=NOP；客户端流 ID 从 3 开始（1 起步、+2）。
//     sing-mux 的客户端与服务端都把 smux 的 KeepAliveDisabled 设为 true，
//     所以这里不发 NOP 保活；服务端也不会因为空闲超时关会话。
//
// 与 `GostRelayMux.swift` 的关系：gost relay 用的也是 smux v1 帧层，但那是
// gost 自己的封装（流上直接是 relay 帧），与服务端「每流先写 SOCKS5 目标」
// 的 sing-mux 语义不同。这里实现**独立通用层**（smux 引擎 + sing-mux 会话/
// 流 + 池），任何出站（VLESS/VMess/Trojan/SS…）都只需提供一个「在底层出站
// 上拨到 sp.mux.sing-box.arpa:444」的工厂即可复用。

/// mihomo `smux` 选项（BaseOption 上的通用出站 mux）。
///
/// 字段与 `adapter/outbound/singmux.go` 的 SingMuxOption 一一对应；默认值语义
/// 照抄 `metacubex/sing-mux` v0.3.12 的 `NewClient`/`offer`。
struct SingMuxOption {
    /// 会话目标：sing-box 的 mux inbound 只认这个固定地址。
    static let sessionDestinationHost = "sp.mux.sing-box.arpa"
    static let sessionDestinationPort: UInt16 = 444

    /// 线上 protocol 字节（smux=0）。
    static let smuxProtocolByte: UInt8 = 0

    var maxConnections = 0
    var minStreams = 0
    var maxStreams = 0
    var padding = false
    /// `only-tcp: true`：UDP 不经过 smux（直接走底层出站）。
    var onlyTCP = false

    struct Parsed {
        /// 是否启用了 smux（`enabled: true`）。
        var enabled = false
        var option: SingMuxOption?
        /// 配置非法时的说明；调用方必须据此拒绝节点，不能静默当作没配。
        var error: String?
    }

    private static func strictBool(_ text: String) -> Bool? {
        switch text.trimmingCharacters(in: .whitespaces).lowercased() {
        case "true": return true
        case "false": return false
        default: return nil
        }
    }

    /// 解析 `maps["smux"]`（ProfileYAML 把嵌套 map 压成扁平 key：
    /// `brutal-opts.enabled`）。未知字段、类型错误都返回 error。
    static func parse(maps: [String: [String: String]]) -> Parsed {
        guard let raw = maps["smux"], !raw.isEmpty else { return Parsed() }

        func failure(_ text: String) -> Parsed {
            Parsed(enabled: false, option: nil, error: "smux 配置无效：\(text)")
        }

        var enabled = false
        var protocolName = ""
        var maxConnections = 0
        var minStreams = 0
        var maxStreams = 0
        var padding = false
        var onlyTCP = false

        for key in raw.keys.sorted() {
            let value = raw[key] ?? ""
            switch key {
            case "enabled":
                guard let parsed = strictBool(value) else {
                    return failure("smux.enabled 必须是 true/false（收到 \(value)）")
                }
                enabled = parsed
            case "protocol":
                protocolName = value.trimmingCharacters(in: .whitespaces).lowercased()
            case "padding":
                guard let parsed = strictBool(value) else {
                    return failure("smux.padding 必须是 true/false（收到 \(value)）")
                }
                padding = parsed
            case "max-connections", "min-streams", "max-streams":
                let text = value.trimmingCharacters(in: .whitespaces)
                guard let number = Int(text), number >= 0 else {
                    return failure("smux.\(key) 只支持非负整数（收到 \(value)）")
                }
                switch key {
                case "max-connections": maxConnections = number
                case "min-streams": minStreams = number
                default: maxStreams = number
                }
            case "only-tcp":
                guard let parsed = strictBool(value) else {
                    return failure("smux.only-tcp 必须是 true/false（收到 \(value)）")
                }
                onlyTCP = parsed
            case "statistic":
                // mihomo 面板显示用的开关，不影响线上行为；接受并忽略。
                guard strictBool(value) != nil else {
                    return failure("smux.statistic 必须是 true/false（收到 \(value)）")
                }
            case "brutal-opts.enabled":
                guard let parsed = strictBool(value) else {
                    return failure("smux.brutal-opts.enabled 必须是 true/false（收到 \(value)）")
                }
                if parsed {
                    return failure("TCP Brutal 未实现（需要 Linux 内核 tcp-brutal 模块，"
                        + "macOS 无法启用）")
                }
            case "brutal-opts.up", "brutal-opts.down":
                // 只在 brutal 启用时才有意义；启用已在上面的键里明确拒绝。
                continue
            default:
                return failure("不支持的字段 smux.\(key)")
            }
        }

        guard enabled else { return Parsed() }

        // mihomo/sing-mux 的 protocol 默认值是 h2mux；本实现只有 smux。
        let resolvedProtocol = protocolName.isEmpty ? "h2mux" : protocolName
        guard resolvedProtocol == "smux" else {
            if ["h2mux", "yamux"].contains(resolvedProtocol) {
                return failure("sing-mux 协议 \(resolvedProtocol) 未实现（只实现 smux；"
                    + "mihomo 不写 protocol 时默认是 h2mux，需要显式写 protocol: smux）")
            }
            return failure("未知的 sing-mux 协议：\(resolvedProtocol)（可选 smux/yamux/h2mux）")
        }

        var option = SingMuxOption()
        option.maxConnections = maxConnections
        option.minStreams = minStreams
        option.maxStreams = maxStreams
        option.padding = padding
        option.onlyTCP = onlyTCP
        // 与 sing-mux Client 一致：两个上限都是 0 时 min-streams 被强制成 8
        // （此时它不参与选择，语义仍等于「每条逻辑流一个新会话」）。
        if option.maxStreams == 0 && option.maxConnections == 0 {
            option.minStreams = 8
        }
        return Parsed(enabled: true, option: option)
    }

    /// 会话首部（sing-mux `EncodeRequest`）：version + protocol + 可选 padding。
    func sessionRequestHeader() -> Data {
        // 本实现只走 smux，padding 开则 version=1，否则 version=0。
        var out = Data(capacity: 5 + 768)
        out.append(padding ? 1 : 0)
        out.append(Self.smuxProtocolByte)
        if padding {
            out.append(1)
            let paddingLength = 256 + Int.random(in: 0..<512)
            out.append(UInt8((paddingLength >> 8) & 0xff))
            out.append(UInt8(paddingLength & 0xff))
            out.append(Data(count: paddingLength))
        }
        return out
    }
}

// MARK: - smux v1 帧层（通用）

/// 通用 smux v1 会话：在任意 `ProxyStream` 上按 xtaci/smux v1 帧收发。
///
/// 会话状态（流表/连接状态/待写帧）由 `lock` 保护；底层字节流同一时刻只有
/// 一个 receive 在途（读循环串行链式）、只有一个 send 在途（写 pump 串行）。
/// 流对象把「缓冲数据 + 一个在途 receive」放在自己的锁里，会话只负责投递。
final class SmuxSession: @unchecked Sendable {
    /// 可选协议级异常诊断回调（由 NE 主控挂接，独立单测默认 nil 零开销）。
    nonisolated(unsafe) static var diagnosticSink: (@Sendable (_ stage: String, _ message: String) -> Void)?
    static let protocolVersion: UInt8 = 1
    static let headerSize = 8
    /// 与 smux 默认 `MaxFrameSize`（32768）一致；v1 的 length 是 u16。
    static let maxFrameSize = 32768

    fileprivate enum Command: UInt8 {
        case syn = 0
        case fin = 1
        case psh = 2
        case nop = 3
    }

    fileprivate let transport: ProxyStream
    fileprivate let queue: DispatchQueue
    private let writeQueue: DispatchQueue
    /// 错误文本前缀，例如 "sing-mux" / "gost-relay mux"。
    fileprivate let label: String
    private let closeMessage: String
    fileprivate let errorText: @Sendable (Error) -> String

    private let lock = NSLock()
    private var streams: [UInt32: SmuxStream] = [:]
    private var nextStreamID: UInt32 = 1
    private var closed = false
    private var closeError: Error?
    private static let rxReadSize = 262_144
    private static let maxCoalesceWriteBytes = 262_144

    private var pendingWrites: [(Data, ((Error?) -> Void)?)] = []
    private var pendingWriteHead = 0
    /// 已经从待写队列取出、正在 transport 上发的批次 completion 列表。
    /// 会话关闭 / 底层取消时 transport 的 send completion 不保证回调
    /// （NWConnection 取消后常见），必须由 close 显式失败，否则调用方的
    /// send 永远挂住。
    private var inFlightCompletions: [(Error?) -> Void] = []
    /// 是否有帧正在 transport 上发（与 inFlightCompletions 是否为空无关）。
    private var writeInFlight = false
    private var writing = false
    private var keepAlive: DispatchSourceTimer?

    /// 读循环独占缓冲（单在途 receive 链串行访问，无需持锁）。
    private var rxBuffer = Data()
    private var rxOffset = 0

    /// 会话死掉时回调（池据此清掉缓存的会话）。在会话内部队列上调用。
    var onClose: ((Error) -> Void)?

    /// - Parameter keepAliveInterval: nil = 不发 NOP（sing-mux 默认）；
    ///   gost relay 需要 10s（服务端 KeepAliveTimeout=30s）。
    init(transport: ProxyStream, queue: DispatchQueue, label: String,
         closeMessage: String, keepAliveInterval: TimeInterval? = nil,
         errorText: @escaping @Sendable (Error) -> String = { singMuxErrorText($0) }) {
        self.transport = transport
        self.queue = queue
        self.writeQueue = DispatchQueue(label: "smux.write.\(UUID().uuidString)")
        self.label = label
        self.closeMessage = closeMessage
        self.errorText = errorText
        transport.onFailure = { [weak self] error in
            self?.close(with: error)
        }
        if let keepAliveInterval {
            startKeepAlive(interval: keepAliveInterval)
        }
        readNext()
    }

    var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    var error: Error? {
        lock.lock(); defer { lock.unlock() }
        return closeError
    }

    /// 当前打开的流数（smux `NumStreams`，池的选择逻辑用它）。
    var openStreamCount: Int {
        lock.lock(); defer { lock.unlock() }
        return streams.count
    }

    /// 开一条逻辑流。成功回调在传入 queue 上。
    func openStream(queue: DispatchQueue,
                    completion: @escaping @Sendable (Result<SmuxStream, Error>) -> Void) {
        let sid: UInt32
        lock.lock()
        if closed {
            let error = closeError ?? DialerError.transport("\(label) 会话已关闭")
            lock.unlock()
            queue.async { completion(.failure(error)) }
            return
        }
        nextStreamID += 2
        sid = nextStreamID
        let muxStream = SmuxStream(id: sid, session: self)
        streams[sid] = muxStream
        lock.unlock()

        enqueue(Self.frame(.syn, sid: sid, payload: nil)) { [weak self] error in
            if let error {
                self?.removeStream(sid)
                queue.async { completion(.failure(error)) }
            } else {
                queue.async { completion(.success(muxStream)) }
            }
        }
    }

    func close() {
        close(with: DialerError.transport(closeMessage))
    }

    func removeStream(_ sid: UInt32) {
        lock.lock()
        streams.removeValue(forKey: sid)
        lock.unlock()
    }

    // MARK: - 写

    fileprivate func enqueue(_ data: Data, completion: ((Error?) -> Void)? = nil) {
        var failure: Error?
        lock.lock()
        if closed {
            failure = closeError ?? DialerError.transport(closeMessage)
        } else {
            pendingWrites.append((data, completion))
        }
        let start = !writing && pendingWriteHead < pendingWrites.count
        if start { writing = true }
        lock.unlock()
        if let failure {
            completion?(failure)
            return
        }
        if start { pumpWrites() }
    }

    private func pumpWrites() {
        lock.lock()
        if closed || pendingWriteHead >= pendingWrites.count {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
            writing = false
            lock.unlock()
            return
        }
        let (firstData, firstComp) = pendingWrites[pendingWriteHead]
        pendingWriteHead += 1
        inFlightCompletions.removeAll(keepingCapacity: true)
        if let firstComp { inFlightCompletions.append(firstComp) }

        var batch = firstData
        if pendingWriteHead < pendingWrites.count && batch.count < Self.maxCoalesceWriteBytes {
            var total = batch.count
            var endIndex = pendingWriteHead
            while endIndex < pendingWrites.count {
                let nextCount = pendingWrites[endIndex].0.count
                if total + nextCount > Self.maxCoalesceWriteBytes { break }
                total += nextCount
                endIndex += 1
            }
            if endIndex > pendingWriteHead {
                var merged = Data(capacity: total)
                merged.append(batch)
                for i in pendingWriteHead..<endIndex {
                    merged.append(pendingWrites[i].0)
                    if let comp = pendingWrites[i].1 { inFlightCompletions.append(comp) }
                }
                pendingWriteHead = endIndex
                batch = merged
            }
        }
        if pendingWriteHead == pendingWrites.count {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
        } else if pendingWriteHead >= 64 && pendingWriteHead * 2 >= pendingWrites.count {
            pendingWrites.removeFirst(pendingWriteHead)
            pendingWriteHead = 0
        }
        writeInFlight = true
        lock.unlock()

        transport.send(batch) { [weak self] error in
            guard let self else {
                firstComp?(error)
                return
            }
            self.lock.lock()
            // close() 已经处理过这一批（writeInFlight=false），不能重复回调，
            // 也不能再拉起 pump。
            guard self.writeInFlight else {
                self.lock.unlock()
                return
            }
            self.writeInFlight = false
            let completions = self.inFlightCompletions
            self.inFlightCompletions.removeAll(keepingCapacity: true)
            let hasMore = !self.closed && self.pendingWriteHead < self.pendingWrites.count
            if !hasMore { self.writing = false }
            self.lock.unlock()
            if let error {
                for comp in completions { comp(error) }
                self.close(with: error)
                return
            }
            for comp in completions { comp(nil) }
            if hasMore {
                self.writeQueue.async { self.pumpWrites() }
            }
        }
    }

    fileprivate static func frame(_ command: Command, sid: UInt32, payload: Data?) -> Data {
        let length = payload?.count ?? 0
        var out = Data(count: headerSize + length)
        out.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[0] = protocolVersion
            dst[1] = command.rawValue
            dst[2] = UInt8(length & 0xff)
            dst[3] = UInt8((length >> 8) & 0xff)
            dst[4] = UInt8(sid & 0xff)
            dst[5] = UInt8((sid >> 8) & 0xff)
            dst[6] = UInt8((sid >> 16) & 0xff)
            dst[7] = UInt8((sid >> 24) & 0xff)
            if let payload, length > 0 {
                payload.withUnsafeBytes { srcRaw in
                    if let src = srcRaw.baseAddress {
                        memcpy(dst + headerSize, src, length)
                    }
                }
            }
        }
        return out
    }

    // MARK: - 读

    private func readNext() {
        if isClosed { return }
        transport.receive(maximumLength: Self.rxReadSize) { [weak self] data, done, error in
            guard let self else { return }
            if self.isClosed { return }
            if let error {
                self.close(with: DialerError.transport(
                    "\(self.label) 读失败：\(self.errorText(error))"))
                return
            }
            if let data, !data.isEmpty {
                if self.rxOffset == self.rxBuffer.count {
                    self.rxBuffer = data
                    self.rxOffset = 0
                } else {
                    self.rxBuffer.append(data)
                }
                if !self.drainRXBuffer() { return }
            }
            if done {
                let remaining = self.rxBuffer.count - self.rxOffset
                if remaining > 0 {
                    self.close(with: DialerError.transport("\(self.label) 载荷被截断"))
                } else {
                    self.close(with: DialerError.transport("\(self.label) 会话被对端关闭"))
                }
                return
            }
            self.readNext()
        }
    }

    /// 解析 rxBuffer 中所有完整帧。返回 false 表示会话已因协议错误关闭。
    private func drainRXBuffer() -> Bool {
        while true {
            let available = rxBuffer.count - rxOffset
            guard available >= Self.headerSize else { break }
            let base = rxBuffer.startIndex + rxOffset
            let ver = rxBuffer[base]
            guard ver == Self.protocolVersion else {
                close(with: DialerError.transport(
                    "\(label) 版本不一致：服务端发 0x\(String(format: "%02x", ver))，"
                    + "客户端是 v\(Self.protocolVersion)（sing-mux 只支持 smux v1）"))
                return false
            }
            let cmdByte = rxBuffer[base + 1]
            let command = Command(rawValue: cmdByte)
            let length = Int(rxBuffer[base + 2]) | Int(rxBuffer[base + 3]) << 8
            let sid = UInt32(rxBuffer[base + 4])
                | (UInt32(rxBuffer[base + 5]) << 8)
                | (UInt32(rxBuffer[base + 6]) << 16)
                | (UInt32(rxBuffer[base + 7]) << 24)

            switch command {
            case .nop:
                guard length == 0 else {
                    close(with: DialerError.transport("\(label) NOP 帧带载荷"))
                    return false
                }
                rxOffset += Self.headerSize
            case .syn:
                close(with: DialerError.transport("\(label) 服务端发起了流（本实现只做客户端开流）"))
                return false
            case .fin:
                guard length == 0 else {
                    close(with: DialerError.transport("\(label) FIN 帧带载荷"))
                    return false
                }
                rxOffset += Self.headerSize
                lock.lock()
                let target = streams[sid]
                lock.unlock()
                target?.remoteFIN()
            case .psh:
                if length == 0 {
                    rxOffset += Self.headerSize
                    continue
                }
                guard available >= Self.headerSize + length else {
                    compactRXBufferIfNeeded()
                    return true
                }
                let payloadStart = base + Self.headerSize
                let payload = Data(rxBuffer[payloadStart..<(payloadStart + length)])
                rxOffset += Self.headerSize + length
                lock.lock()
                let target = streams[sid]
                lock.unlock()
                target?.append(payload)
            case nil:
                close(with: DialerError.transport(
                    "\(label) 未知命令 0x\(String(format: "%02x", cmdByte))"))
                return false
            }
        }
        compactRXBufferIfNeeded()
        return true
    }

    private func compactRXBufferIfNeeded() {
        if rxOffset == rxBuffer.count {
            rxBuffer = Data()
            rxOffset = 0
        } else if rxOffset >= 65_536 && rxOffset * 2 >= rxBuffer.count {
            rxBuffer.removeFirst(rxOffset)
            rxOffset = 0
        }
    }

    // MARK: - 保活

    private func startKeepAlive(interval: TimeInterval) {
        let timer = DispatchSource.makeTimerSource(queue: writeQueue)
        timer.schedule(deadline: .now() + interval, repeating: interval)
        timer.setEventHandler { [weak self] in
            guard let self, !self.isClosed else { return }
            self.enqueue(Self.frame(.nop, sid: 0, payload: nil))
        }
        timer.resume()
        keepAlive = timer
    }

    // MARK: - 关闭

    func close(with error: Error) {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        closeError = error
        let diagLabel = label
        let diagText = errorText(error)
        let victims = streams
        streams.removeAll()
        let writers = pendingWriteHead < pendingWrites.count
            ? Array(pendingWrites[pendingWriteHead...])
            : []
        pendingWrites.removeAll()
        pendingWriteHead = 0
        let inFlight = writeInFlight ? inFlightCompletions : []
        writeInFlight = false
        inFlightCompletions.removeAll()
        writing = false
        lock.unlock()

        Self.diagnosticSink?("mux_close", "\(diagLabel): \(diagText)")
        keepAlive?.cancel()
        keepAlive = nil
        transport.cancel()
        for comp in inFlight { comp(error) }
        for (_, completion) in writers { completion?(error) }
        for (_, victim) in victims { victim.fail(error) }
        queue.async { [weak self] in
            self?.onClose?(error)
        }
    }
}

/// 一条 smux 逻辑流，对上层就是普通 `ProxyStream`。
final class SmuxStream: ProxyStream, @unchecked Sendable {
    let id: UInt32
    private let session: SmuxSession

    private let lock = NSLock()
    private var buffer = Data()
    private var bufferOffset = 0
    private var pendingReceive: ((Int, (Data?, Bool, Error?) -> Void))?
    private var eof = false
    private var failed: Error?
    private var localFIN = false
    private var cancelled = false

    var onFailure: ((Error) -> Void)?

    init(id: UInt32, session: SmuxSession) {
        self.id = id
        self.session = session
    }

    // MARK: ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(failed)
            return
        }
        if cancelled || localFIN {
            lock.unlock()
            completion(DialerError.transport("\(session.label) 流已关闭"))
            return
        }
        lock.unlock()
        guard !data.isEmpty else {
            completion(nil)
            return
        }
        session.enqueue(SmuxSession.packedDataFrames(id: id, payload: data), completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(nil, true, failed)
            return
        }
        let buffered = buffer.count - bufferOffset
        if buffered > 0 {
            let chunk = takeBufferedLocked(maxLen: max(1, maximumLength))
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if eof {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        if pendingReceive != nil {
            lock.unlock()
            completion(nil, true, DialerError.transport(
                "\(session.label) 流同时有两个 receive 在途"))
            return
        }
        pendingReceive = (max(1, maximumLength), completion)
        lock.unlock()
    }

    func finishSend() {
        // smux v1 线协议不支持单向半关闭（收到 cmdFIN 会直接令对端 Write 返回 io.EOF，
        // 与上游 sing-mux 不实现 CloseWrite 一致）；真正关闭由 cancel() 发 cmdFIN。
    }

    func cancel() {
        lock.lock()
        if cancelled {
            lock.unlock()
            return
        }
        cancelled = true
        let pending = pendingReceive
        pendingReceive = nil
        buffer = Data()
        bufferOffset = 0
        let hadSentFIN = localFIN
        localFIN = true
        lock.unlock()
        pending?.1(nil, true, DialerError.transport("\(session.label) 流已取消"))
        if !hadSentFIN {
            session.enqueue(SmuxSession.finFrame(id: id))
        }
        session.removeStream(id)
    }

    // MARK: 会话投递

    fileprivate func append(_ data: Data) {
        var deliver: ((Int, (Data?, Bool, Error?) -> Void), Data)?
        lock.lock()
        if failed != nil || cancelled || eof {
            lock.unlock()
            return
        }
        let buffered = buffer.count - bufferOffset
        if buffered == 0, let pending = pendingReceive, data.count <= pending.0 {
            pendingReceive = nil
            deliver = (pending, data)
        } else {
            if buffered == 0 {
                buffer = data
                bufferOffset = 0
            } else {
                buffer.append(data)
            }
            if let pending = pendingReceive {
                let chunk = takeBufferedLocked(maxLen: pending.0)
                pendingReceive = nil
                deliver = (pending, chunk)
            }
        }
        lock.unlock()
        if let deliver {
            deliver.0.1(deliver.1, false, nil)
        }
    }

    private func takeBufferedLocked(maxLen: Int) -> Data {
        let buffered = buffer.count - bufferOffset
        if buffered <= maxLen && bufferOffset == 0 {
            let out = buffer
            buffer = Data()
            return out
        }
        let n = min(maxLen, buffered)
        let start = buffer.startIndex + bufferOffset
        let chunk = Data(buffer[start..<(start + n)])
        bufferOffset += n
        if bufferOffset == buffer.count {
            buffer = Data()
            bufferOffset = 0
        } else if bufferOffset >= 65_536 && bufferOffset * 2 >= buffer.count {
            buffer.removeFirst(bufferOffset)
            bufferOffset = 0
        }
        return chunk
    }

    fileprivate func remoteFIN() {
        var deliver: (Int, (Data?, Bool, Error?) -> Void)?
        lock.lock()
        eof = true
        if buffer.count == bufferOffset, let pending = pendingReceive {
            pendingReceive = nil
            deliver = pending
        }
        let bothClosed = localFIN
        lock.unlock()
        if let deliver {
            deliver.1(nil, true, nil)
        }
        if bothClosed { session.removeStream(id) }
    }

    fileprivate func fail(_ error: Error) {
        var pending: ((Int, (Data?, Bool, Error?) -> Void))?
        lock.lock()
        if failed != nil {
            lock.unlock()
            return
        }
        failed = error
        pending = pendingReceive
        pendingReceive = nil
        lock.unlock()
        pending?.1(nil, true, error)
        onFailure?(error)
    }
}

extension SmuxSession {
    /// 将一段载荷按 maxFrameSize(32768) 切分为连续的 smux v1 PSH 帧，单次分配打包。
    fileprivate static func packedDataFrames(id: UInt32, payload: Data) -> Data {
        let total = payload.count
        let chunkSize = maxFrameSize
        let frameCount = (total + chunkSize - 1) / chunkSize
        var out = Data(count: total + frameCount * headerSize)
        let id0 = UInt8(id & 0xff)
        let id1 = UInt8((id >> 8) & 0xff)
        let id2 = UInt8((id >> 16) & 0xff)
        let id3 = UInt8((id >> 24) & 0xff)
        payload.withUnsafeBytes { srcRaw in
            out.withUnsafeMutableBytes { dstRaw in
                guard let src = srcRaw.baseAddress,
                      let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return
                }
                var srcOff = 0
                var dstOff = 0
                while srcOff < total {
                    let len = min(chunkSize, total - srcOff)
                    dst[dstOff] = protocolVersion
                    dst[dstOff + 1] = Command.psh.rawValue
                    dst[dstOff + 2] = UInt8(len & 0xff)
                    dst[dstOff + 3] = UInt8((len >> 8) & 0xff)
                    dst[dstOff + 4] = id0
                    dst[dstOff + 5] = id1
                    dst[dstOff + 6] = id2
                    dst[dstOff + 7] = id3
                    memcpy(dst + dstOff + headerSize, src + srcOff, len)
                    srcOff += len
                    dstOff += headerSize + len
                }
            }
        }
        return out
    }

    fileprivate static func finFrame(id: UInt32) -> Data {
        var out = Data(count: headerSize)
        out.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[0] = protocolVersion
            dst[1] = Command.fin.rawValue
            dst[2] = 0
            dst[3] = 0
            dst[4] = UInt8(id & 0xff)
            dst[5] = UInt8((id >> 8) & 0xff)
            dst[6] = UInt8((id >> 16) & 0xff)
            dst[7] = UInt8((id >> 24) & 0xff)
        }
        return out
    }
}

// MARK: - sing-mux padding 流

/// sing-mux 的 padding 层（`sing-mux/padding.go`）：会话首部之后的前 16 次
/// 读/写，每次数据都包成 `origLen(u16 BE) | paddingLen(u16 BE) | data | padding`。
/// 16 次之后退化成裸字节流。服务端 `multiplex.padding: true` 时客户端必须开
/// padding，否则服务端以 "non-padded connection rejected" 断开。
final class SingMuxPaddingStream: ProxyStream, @unchecked Sendable {
    private static let paddedFrameCount = 16

    private let inner: ProxyStream
    private let writeQueue: DispatchQueue
    private let lock = NSLock()

    // 写
    private var writeQueueItems: [(Data, (Error?) -> Void)] = []
    private var writeQueueHead = 0
    private var writing = false
    private var writeFrames = 0

    // 读
    private var pendingRead: (Int, (Data?, Bool, Error?) -> Void)?
    private var reading = false
    private var readFrames = 0
    private var readBuffer = Data()
    private var readBufferOffset = 0
    private var frameRemaining = 0
    private var paddingRemaining = 0
    private var eof = false
    private var failed: Error?
    private var onFailureStorage: ((Error) -> Void)?

    init(inner: ProxyStream, queue: DispatchQueue) {
        self.inner = inner
        self.writeQueue = queue
        inner.onFailure = { [weak self] error in
            self?.fail(error)
        }
    }

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock()
            let failed = self.failed
            onFailureStorage = newValue
            lock.unlock()
            if let failed { newValue?(failed) }
        }
    }

    // MARK: 写

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(failed)
            return
        }
        // 前 16 帧写完且队列清空后，退化为裸字节流直通，免去排队与线程切换。
        if writeFrames >= Self.paddedFrameCount && !writing && writeQueueHead >= writeQueueItems.count {
            lock.unlock()
            inner.send(data, completion: completion)
            return
        }
        writeQueueItems.append((data, completion))
        let start = !writing
        if start { writing = true }
        lock.unlock()
        if start { pumpWrite() }
    }

    private func pumpWrite() {
        lock.lock()
        if failed != nil {
            writing = false
            let items = writeQueueHead < writeQueueItems.count
                ? Array(writeQueueItems[writeQueueHead...])
                : []
            writeQueueItems.removeAll()
            writeQueueHead = 0
            let error = failed
            lock.unlock()
            for (_, completion) in items { completion(error) }
            return
        }
        guard writeQueueHead < writeQueueItems.count else {
            writeQueueItems.removeAll(keepingCapacity: true)
            writeQueueHead = 0
            writing = false
            lock.unlock()
            return
        }
        let (data, completion) = writeQueueItems[writeQueueHead]
        writeQueueHead += 1
        var payload = data
        var pieceCompletion: ((Error?) -> Void)? = completion
        if writeFrames < Self.paddedFrameCount {
            writeFrames += 1
            let chunk: Data
            if data.count > 65535 {
                let split = data.startIndex + 65535
                chunk = Data(data[data.startIndex..<split])
                writeQueueHead -= 1
                writeQueueItems[writeQueueHead] = (Data(data[split..<data.endIndex]), completion)
                pieceCompletion = nil
            } else {
                chunk = data
            }
            let paddingLength = 256 + Int.random(in: 0..<512)
            var framed = Data(count: 4 + chunk.count + paddingLength)
            framed.withUnsafeMutableBytes { dstRaw in
                guard let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                dst[0] = UInt8((chunk.count >> 8) & 0xff)
                dst[1] = UInt8(chunk.count & 0xff)
                dst[2] = UInt8((paddingLength >> 8) & 0xff)
                dst[3] = UInt8(paddingLength & 0xff)
                if !chunk.isEmpty {
                    chunk.withUnsafeBytes { srcRaw in
                        if let src = srcRaw.baseAddress {
                            memcpy(dst + 4, src, chunk.count)
                        }
                    }
                }
            }
            payload = framed
        }
        if writeQueueHead == writeQueueItems.count {
            writeQueueItems.removeAll(keepingCapacity: true)
            writeQueueHead = 0
        } else if writeQueueHead >= 64 && writeQueueHead * 2 >= writeQueueItems.count {
            writeQueueItems.removeFirst(writeQueueHead)
            writeQueueHead = 0
        }
        lock.unlock()
        inner.send(payload) { [weak self] error in
            guard let self else {
                pieceCompletion?(error)
                return
            }
            if let error {
                pieceCompletion?(error)
                self.fail(error)
                return
            }
            pieceCompletion?(nil)
            self.writeQueue.async { self.pumpWrite() }
        }
    }

    // MARK: 读

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(nil, true, failed)
            return
        }
        if readBuffer.count > readBufferOffset {
            let chunk = takeReadBufferLocked(maxLen: max(1, maximumLength))
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if eof {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        if pendingRead != nil || reading {
            lock.unlock()
            completion(nil, true, DialerError.transport(
                "sing-mux padding 流同时有两个 receive 在途"))
            return
        }
        // 前 16 帧已读完且无残留：退化为裸字节流直通。
        if readFrames >= Self.paddedFrameCount && frameRemaining == 0 && paddingRemaining == 0 {
            lock.unlock()
            inner.receive(maximumLength: max(1, maximumLength)) { [weak self] data, done, error in
                if let error { self?.fail(error); return }
                if done { self?.finishEOF() }
                completion(data, done, error)
            }
            return
        }
        pendingRead = (max(1, maximumLength), completion)
        reading = true
        lock.unlock()
        pumpRead()
    }

    private func takeReadBufferLocked(maxLen: Int) -> Data {
        let avail = readBuffer.count - readBufferOffset
        if avail <= maxLen && readBufferOffset == 0 {
            let out = readBuffer
            readBuffer = Data()
            return out
        }
        let n = min(maxLen, avail)
        let start = readBuffer.startIndex + readBufferOffset
        let chunk = Data(readBuffer[start..<(start + n)])
        readBufferOffset += n
        if readBufferOffset == readBuffer.count {
            readBuffer = Data()
            readBufferOffset = 0
        } else if readBufferOffset >= 65_536 && readBufferOffset * 2 >= readBuffer.count {
            readBuffer.removeFirst(readBufferOffset)
            readBufferOffset = 0
        }
        return chunk
    }

    private func pumpRead() {
        lock.lock()
        guard reading, pendingRead != nil, failed == nil else {
            reading = false
            lock.unlock()
            return
        }
        if readBuffer.count > readBufferOffset {
            let pending = pendingRead!
            let chunk = takeReadBufferLocked(maxLen: pending.0)
            pendingRead = nil
            reading = false
            lock.unlock()
            pending.1(chunk, false, nil)
            return
        }
        if eof {
            let pending = pendingRead!
            pendingRead = nil
            reading = false
            lock.unlock()
            pending.1(nil, true, nil)
            return
        }
        if frameRemaining > 0 {
            // 当前 padding 帧的数据部分还没读完：读一段交给上层（帧剩余与
            // padding 剩余都在状态里，下一次 receive 继续）。
            let pending = pendingRead!
            let want = min(frameRemaining, pending.0)
            lock.unlock()
            inner.receive(maximumLength: max(1, want)) { [weak self] data, done, error in
                guard let self else { return }
                if let error { self.fail(error); return }
                if let data, !data.isEmpty {
                    self.lock.lock()
                    self.frameRemaining -= data.count
                    if self.readBuffer.count == self.readBufferOffset {
                        self.readBuffer = data
                        self.readBufferOffset = 0
                    } else {
                        self.readBuffer.append(data)
                    }
                    self.lock.unlock()
                    self.readQueue { self.pumpRead() }
                } else if done {
                    self.fail(DialerError.transport("sing-mux padding 载荷被截断"))
                } else {
                    self.readQueue { self.pumpRead() }
                }
            }
            return
        }
        if paddingRemaining > 0 {
            let skip = paddingRemaining
            lock.unlock()
            StreamRead.exactly(stream: inner, min(skip, 8192)) { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    self.fail(error)
                case .success(nil):
                    self.fail(DialerError.transport("sing-mux padding 填充被截断"))
                case .success:
                    self.lock.lock()
                    self.paddingRemaining -= min(skip, 8192)
                    self.lock.unlock()
                    self.readQueue { self.pumpRead() }
                }
            }
            return
        }
        if readFrames >= Self.paddedFrameCount {
            // 前 16 帧读完，退化为裸字节流。
            let pending = pendingRead!
            pendingRead = nil
            reading = false
            lock.unlock()
            inner.receive(maximumLength: pending.0) { [weak self] data, done, error in
                if let error {
                    self?.fail(error)
                    pending.1(nil, true, error)
                    return
                }
                if done { self?.finishEOF() }
                pending.1(data, done, error)
            }
            return
        }
        lock.unlock()
        StreamRead.exactly(stream: inner, 4) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.fail(error)
            case .success(nil):
                self.finishEOF()
            case .success(let data?):
                let s = data.startIndex
                let dataLength = Int(data[s]) << 8 | Int(data[s + 1])
                let paddingLength = Int(data[s + 2]) << 8 | Int(data[s + 3])
                self.lock.lock()
                self.readFrames += 1
                self.frameRemaining = dataLength
                self.paddingRemaining = paddingLength
                self.lock.unlock()
                self.readQueue { self.pumpRead() }
            }
        }
    }

    /// 读一帧的数据部分（不超过 pending 需要的长度与帧剩余长度）。
    private func readQueue(_ work: @escaping @Sendable () -> Void) {
        writeQueue.async(execute: work)
    }

    private func finishEOF() {
        lock.lock()
        eof = true
        let pending = pendingRead
        pendingRead = nil
        reading = false
        lock.unlock()
        pending?.1(nil, true, nil)
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failed != nil {
            lock.unlock()
            return
        }
        failed = error
        let pending = pendingRead
        pendingRead = nil
        reading = false
        let handler = onFailureStorage
        let items = writeQueueHead < writeQueueItems.count
            ? Array(writeQueueItems[writeQueueHead...])
            : []
        writeQueueItems.removeAll()
        writeQueueHead = 0
        writing = false
        lock.unlock()
        pending?.1(nil, true, error)
        for (_, completion) in items { completion(error) }
        handler?(error)
        inner.cancel()
    }

    func finishSend() {
        inner.finishSend()
    }

    func cancel() {
        lock.lock()
        if failed != nil {
            lock.unlock()
            inner.cancel()
            return
        }
        let error = DialerError.transport("sing-mux padding 流已取消")
        failed = error
        let pending = pendingRead
        pendingRead = nil
        reading = false
        let items = writeQueueHead < writeQueueItems.count
            ? Array(writeQueueItems[writeQueueHead...])
            : []
        writeQueueItems.removeAll()
        writeQueueHead = 0
        writing = false
        lock.unlock()
        pending?.1(nil, true, error)
        for (_, completion) in items { completion(error) }
        inner.cancel()
    }
}

// MARK: - sing-mux 会话（一条底层连接上的多路复用）

/// 一条底层连接上的 sing-mux 会话：先写会话首部（含 padding 标志），再在
/// smux v1 帧层上开流；每条流负责写目标地址并读响应状态。
final class SingMuxSession: @unchecked Sendable {
    let engine: SmuxSession

    private init(engine: SmuxSession) {
        self.engine = engine
    }

    static func connect(transport: ProxyStream, queue: DispatchQueue,
                        option: SingMuxOption,
                        completion: @escaping @Sendable (Result<SingMuxSession, Error>) -> Void) {
        let header = option.sessionRequestHeader()
        transport.send(header) { error in
            if let error {
                transport.cancel()
                queue.async {
                    completion(.failure(DialerError.transport(
                        "sing-mux 会话首部写失败：\(error.localizedDescription)")))
                }
                return
            }
            let padded: ProxyStream
            if option.padding {
                let paddingQueue = DispatchQueue(label: "sing-mux.padding")
                padded = SingMuxPaddingStream(inner: transport, queue: paddingQueue)
            } else {
                padded = transport
            }
            let engine = SmuxSession(transport: padded, queue: queue,
                                     label: "sing-mux",
                                     closeMessage: "sing-mux 会话已关闭",
                                     keepAliveInterval: nil)
            let session = SingMuxSession(engine: engine)
            queue.async { completion(.success(session)) }
        }
    }

    var isClosed: Bool { engine.isClosed }
    var openStreamCount: Int { engine.openStreamCount }

    func openStream(host: String, port: UInt16, queue: DispatchQueue,
                    completion: @escaping @Sendable (Result<SingMuxStream, Error>) -> Void) {
        engine.openStream(queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let stream):
                completion(.success(SingMuxStream(inner: stream, host: host, port: port)))
            }
        }
    }

    func close() {
        engine.close()
    }
}

// MARK: - 一条带目标地址的 sing-mux 流

/// sing-mux 的逻辑流：首写前拼上 `StreamRequest`（flags + SOCKS5 目标地址），
/// 首次读前消费服务端的 `StreamResponse`（status，失败时带错误文本）。
/// 响应成功之后就是普通字节流。
final class SingMuxStream: ProxyStream, @unchecked Sendable {
    private let inner: SmuxStream
    private let host: String
    private let port: UInt16

    private let lock = NSLock()
    private var requestWritten = false
    private var responseRead = false
    private var failed: Error?
    private var sendQueue: [(Data, (Error?) -> Void)] = []
    private var sendQueueHead = 0
    private var sending = false
    private var pendingReceive: ((Int, (Data?, Bool, Error?) -> Void))?
    private var onFailureStorage: ((Error) -> Void)?

    init(inner: SmuxStream, host: String, port: UInt16) {
        self.inner = inner
        self.host = host
        self.port = port
        inner.onFailure = { [weak self] error in
            self?.fail(error)
        }
    }

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock()
            let failed = self.failed
            onFailureStorage = newValue
            lock.unlock()
            if let failed { newValue?(failed) }
        }
    }

    // MARK: 写

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(failed)
            return
        }
        // StreamRequest 首包已发出且队列已排空：直接透传，免去排队与全局队列跳转。
        if requestWritten && !sending && sendQueueHead >= sendQueue.count {
            lock.unlock()
            guard !data.isEmpty else { completion(nil); return }
            inner.send(data, completion: completion)
            return
        }
        sendQueue.append((data, completion))
        let start = !sending
        if start { sending = true }
        lock.unlock()
        if start { pumpSend() }
    }

    private func pumpSend() {
        lock.lock()
        if failed != nil {
            sending = false
            let items = sendQueueHead < sendQueue.count
                ? Array(sendQueue[sendQueueHead...])
                : []
            sendQueue.removeAll()
            sendQueueHead = 0
            let error = failed
            lock.unlock()
            for (_, completion) in items { completion(error) }
            return
        }
        guard sendQueueHead < sendQueue.count else {
            sendQueue.removeAll(keepingCapacity: true)
            sendQueueHead = 0
            sending = false
            lock.unlock()
            return
        }
        let (data, completion) = sendQueue[sendQueueHead]
        sendQueueHead += 1
        if sendQueueHead == sendQueue.count {
            sendQueue.removeAll(keepingCapacity: true)
            sendQueueHead = 0
        } else if sendQueueHead >= 64 && sendQueueHead * 2 >= sendQueue.count {
            sendQueue.removeFirst(sendQueueHead)
            sendQueueHead = 0
        }
        var payload = data
        if !requestWritten {
            guard let address = SOCKS5Address.encode(host: host, port: port) else {
                let error = DialerError.badConfig("sing-mux 目标地址编码失败：\(host):\(port)")
                lock.unlock()
                completion(error)
                fail(error)
                return
            }
            requestWritten = true
            var request = Data(capacity: 2 + address.count + data.count)
            request.append(0)
            request.append(0) // flags：TCP
            request.append(contentsOf: address)
            request.append(data)
            payload = request
        }
        lock.unlock()
        guard !payload.isEmpty else {
            completion(nil)
            writeQueueAsync { self.pumpSend() }
            return
        }
        inner.send(payload) { [weak self] error in
            guard let self else {
                completion(error)
                return
            }
            if let error {
                completion(error)
                self.fail(error)
                return
            }
            completion(nil)
            self.writeQueueAsync { self.pumpSend() }
        }
    }

    // MARK: 读

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let failed {
            lock.unlock()
            completion(nil, true, failed)
            return
        }
        if responseRead {
            lock.unlock()
            inner.receive(maximumLength: maximumLength, completion: completion)
            return
        }
        if pendingReceive != nil {
            lock.unlock()
            completion(nil, true, DialerError.transport(
                "sing-mux 流同时有两个 receive 在途"))
            return
        }
        pendingReceive = (maximumLength, completion)
        let needRequest = !requestWritten
        var startSend = false
        if needRequest {
            // 服务端必须先收到目标地址才会 dial；统一走 sendQueue 串行发首包，
            // 避免与并发 send() 竞态导致 StreamRequest 不在首字节。
            sendQueue.append((Data(), { [weak self] error in
                if error == nil { self?.readResponseStatus() }
            }))
            if !sending {
                sending = true
                startSend = true
            }
        }
        lock.unlock()
        if needRequest {
            if startSend { writeQueueAsync { self.pumpSend() } }
        } else {
            readResponseStatus()
        }
    }

    private func readResponseStatus() {
        StreamRead.exactly(stream: inner, 1) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.fail(error)
            case .success(nil):
                self.fail(DialerError.transport("sing-mux 流在响应前被对端关闭"))
            case .success(let data?):
                let status = data[data.startIndex]
                if status == 0 {
                    self.deliverResponseSuccess()
                } else if status == 1 {
                    self.readErrorText { message in
                        self.fail(DialerError.rejected(
                            "sing-mux 目标连接失败：\(message.isEmpty ? "服务端未给出原因" : message)"))
                    }
                } else {
                    self.fail(DialerError.transport("sing-mux 未知响应状态 \(status)"))
                }
            }
        }
    }

    private func deliverResponseSuccess() {
        lock.lock()
        responseRead = true
        let pending = pendingReceive
        pendingReceive = nil
        lock.unlock()
        guard let pending else { return }
        inner.receive(maximumLength: pending.0) { [weak self] data, done, error in
            if let error { self?.fail(error); return }
            pending.1(data, done, error)
        }
    }

    /// 读 Go `binary.ReadUvarint` 编码的错误文本：7 位一组、低字节在前。
    private func readErrorText(completion: @escaping @Sendable (String) -> Void) {
        let reader = SingMuxErrorTextReader(stream: inner,
                                            onMessage: completion,
                                            onFailure: { [weak self] error in
                                                self?.fail(error)
                                            })
        reader.step()
    }

    private func writeQueueAsync(_ work: @escaping @Sendable () -> Void) {
        DispatchQueue.global().async(execute: work)
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failed != nil {
            lock.unlock()
            return
        }
        failed = error
        let pending = pendingReceive
        pendingReceive = nil
        let handler = onFailureStorage
        let items = sendQueueHead < sendQueue.count
            ? Array(sendQueue[sendQueueHead...])
            : []
        sendQueue.removeAll()
        sendQueueHead = 0
        sending = false
        lock.unlock()
        pending?.1(nil, true, error)
        for (_, completion) in items { completion(error) }
        handler?(error)
        inner.cancel()
    }

    // MARK: ProxyStream

    func finishSend() {
        // smux v1 不支持单向半关闭，不发 cmdFIN。
        inner.finishSend()
    }

    func cancel() {
        lock.lock()
        if failed != nil {
            lock.unlock()
            inner.cancel()
            return
        }
        let error = DialerError.transport("sing-mux 流已取消")
        failed = error
        let pending = pendingReceive
        pendingReceive = nil
        let items = sendQueueHead < sendQueue.count
            ? Array(sendQueue[sendQueueHead...])
            : []
        sendQueue.removeAll()
        sendQueueHead = 0
        sending = false
        lock.unlock()
        pending?.1(nil, true, error)
        for (_, completion) in items { completion(error) }
        inner.cancel()
    }
}

// MARK: - sing-mux 连接池

/// sing-mux 客户端池：把「在底层出站上连到 sp.mux.sing-box.arpa:444」的工厂
/// 包成按 mihomo/sing-mux 语义选择会话的多路复用拨号器。
///
/// 会话选择照抄 `metacubex/sing-mux` v0.3.12 `Client.offer`/`selectSession`：
///   - 两个上限都为 0（默认）：除完全空闲的会话外，每条逻辑流新建会话
///     （`max-streams: 0` 时不进入复用分支；这是上游行为，不是这里的选择）；
///   - `max-connections > 0`：会话数未达上限、或当前会话流数 < `min-streams`
///     时复用；否则新建；
///   - `max-connections == 0, max-streams > 0`：当前会话流数 < `max-streams`
///     时复用；否则新建。
/// 会话创建串行化（并发首连只建一条，与上游 offer 在 access 锁内建连一致）。
final class SingMuxClient: @unchecked Sendable {
    struct Stats: Sendable {
        let sessionsCreated: Int
        let sessionsReused: Int
        let streamsOpened: Int
        let sessionsAlive: Int
    }

    typealias TransportFactory = @Sendable
        (DispatchQueue, @escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void

    private let option: SingMuxOption
    private let factory: TransportFactory
    private let label: String
    private let lock = NSLock()
    private var sessions: [SingMuxSession] = []
    private var creating = false
    private var waiters: [@Sendable (Result<SingMuxSession, Error>) -> Void] = []
    private var createdCount = 0
    private var reusedCount = 0
    private var openedCount = 0
    private var nextSessionID = 0
    private var generation: UInt64 = 0

    init(option: SingMuxOption, label: String, factory: @escaping TransportFactory) {
        self.option = option
        self.label = label
        self.factory = factory
    }

    func stats() -> Stats {
        lock.lock(); defer { lock.unlock() }
        sessions.removeAll { $0.isClosed }
        return Stats(sessionsCreated: createdCount, sessionsReused: reusedCount,
                     streamsOpened: openedCount, sessionsAlive: sessions.count)
    }

    /// 拨一条逻辑连接到 host:port。失败时重试一次（与 sing-mux openStream 的
    /// 两次尝试一致：会话在空闲期死掉时换新会话，第二次仍失败就明确报错）。
    func dial(host: String, port: UInt16, queue: DispatchQueue,
              completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        dial(host: host, port: port, queue: queue, attempt: 0, completion: completion)
    }

    private func dial(host: String, port: UInt16, queue: DispatchQueue, attempt: Int,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        offer(queue: queue) { [weak self] result in
            guard let self else {
                queue.async { completion(.failure(DialerError.transport("sing-mux 已释放"))) }
                return
            }
            switch result {
            case .failure(let error):
                if attempt < 1 {
                    self.dial(host: host, port: port, queue: queue,
                              attempt: attempt + 1, completion: completion)
                } else {
                    queue.async { completion(.failure(error)) }
                }
            case .success(let session):
                session.openStream(host: host, port: port, queue: queue) { openResult in
                    switch openResult {
                    case .success(let stream):
                        self.lock.lock(); self.openedCount += 1; self.lock.unlock()
                        completion(.success(stream))
                    case .failure(let error):
                        _ = session
                        if attempt < 1 {
                            self.dial(host: host, port: port, queue: queue,
                                      attempt: attempt + 1, completion: completion)
                        } else {
                            queue.async { completion(.failure(error)) }
                        }
                    }
                }
            }
        }
    }

    private func offer(queue: DispatchQueue,
                       completion: @escaping @Sendable (Result<SingMuxSession, Error>) -> Void) {
        lock.lock()
        sessions.removeAll { $0.isClosed }
        if let session = selectSessionLocked() {
            reusedCount += 1
            lock.unlock()
            queue.async { completion(.success(session)) }
            return
        }
        if creating {
            waiters.append { result in queue.async { completion(result) } }
            lock.unlock()
            return
        }
        creating = true
        waiters.append { result in queue.async { completion(result) } }
        let sessionID: Int
        sessionID = nextSessionID
        nextSessionID += 1
        let gen = generation
        lock.unlock()

        let sessionQueue = DispatchQueue(label: "\(label).session.\(sessionID)")
        factory(sessionQueue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.finishCreation(.failure(error), generation: gen)
            case .success(let transport):
                SingMuxSession.connect(transport: transport, queue: sessionQueue,
                                       option: self.option) { connectResult in
                    self.finishCreation(connectResult, generation: gen)
                }
            }
        }
    }

    /// 选择可复用的会话（持锁调用）。
    private func selectSessionLocked() -> SingMuxSession? {
        guard let session = sessions.min(by: { $0.openStreamCount < $1.openStreamCount })
        else { return nil }
        let streams = session.openStreamCount
        if streams == 0 { return session }
        if option.maxConnections > 0 {
            if sessions.count >= option.maxConnections || streams < option.minStreams {
                return session
            }
        } else if option.maxStreams > 0 && streams < option.maxStreams {
            return session
        }
        return nil
    }

    private func finishCreation(_ result: Result<SingMuxSession, Error>,
                                generation gen: UInt64) {
        lock.lock()
        guard self.generation == gen else {
            lock.unlock()
            if case .success(let stale) = result { stale.close() }
            return
        }
        creating = false
        let pending = waiters
        waiters.removeAll()
        if case .success(let session) = result {
            sessions.append(session)
            createdCount += 1
        }
        lock.unlock()
        if case .failure = result {
            // 创建失败：等待中的并发拨号直接拿到同一个明确错误，不再各自重试。
            for waiter in pending { waiter(result) }
            return
        }
        for waiter in pending { waiter(result) }
    }

    func closeAll() {
        lock.lock()
        generation &+= 1
        let current = sessions
        sessions.removeAll()
        creating = false
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        let err = DialerError.transport("network reset")
        for w in pending { w(.failure(err)) }
        for s in current { s.close() }
    }
}

/// 读 sing-mux stream 失败响应（status=1）里的 `varint 长度 + 文本`。
///
/// 状态放在类里而不是闭包捕获的 var：`StreamRead` 的 completion 是
/// `@Sendable`，递归读 varint 时不能捕获可变的局部量。
private final class SingMuxErrorTextReader: @unchecked Sendable {
    private let stream: ProxyStream
    private let onMessage: @Sendable (String) -> Void
    private let onFailure: @Sendable (Error) -> Void
    private var value: UInt64 = 0
    private var shift: UInt64 = 0

    init(stream: ProxyStream, onMessage: @escaping @Sendable (String) -> Void,
         onFailure: @escaping @Sendable (Error) -> Void) {
        self.stream = stream
        self.onMessage = onMessage
        self.onFailure = onFailure
    }

    func step() {
        StreamRead.exactly(stream: stream, 1) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.onFailure(error)
            case .success(nil):
                self.onFailure(DialerError.transport("sing-mux 错误响应被截断"))
            case .success(let data?):
                let byte = data[data.startIndex]
                if self.shift > 63 || (self.shift == 63 && byte > 0x01) {
                    self.onFailure(DialerError.transport("sing-mux 错误响应 varint 溢出"))
                    return
                }
                self.value |= UInt64(byte & 0x7f) << self.shift
                if byte & 0x80 != 0 {
                    self.shift += 7
                    self.step()
                    return
                }
                guard self.value <= 8192 else {
                    self.onFailure(DialerError.transport(
                        "sing-mux 错误响应长度异常：\(self.value)"))
                    return
                }
                let length = Int(self.value)
                guard length > 0 else {
                    self.onMessage("")
                    return
                }
                StreamRead.exactly(stream: self.stream, length) { [weak self] message in
                    guard let self else { return }
                    switch message {
                    case .failure(let error):
                        self.onFailure(error)
                    case .success(nil):
                        self.onFailure(DialerError.transport("sing-mux 错误响应被截断"))
                    case .success(let text?):
                        self.onMessage(String(decoding: text, as: UTF8.self))
                    }
                }
            }
        }
    }
}
