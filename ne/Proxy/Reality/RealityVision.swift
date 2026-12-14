import Foundation

/// xtls-rprx-vision 的封帧 / 解帧（VLESS 的 `flow: xtls-rprx-vision`）。
///
/// ── 线上格式（以 xray-core proxy/proxy.go 的 VisionWriter/VisionReader 为准）──
///
/// 上行（客户端→服务端）业务字节在 VLESS 请求头之后，先是一个 16 字节 UUID，
/// 然后是一串「块」：
///
///     cmd(1) | contentLen(2) | paddingLen(2) | content | padding(全 0)
///
///   cmd 0x00 = Continue（后面还有块）
///   cmd 0x01 = End     （后续字节不再封帧；**仍然走外层 TLS**）
///   cmd 0x02 = Direct  （后续字节不再封帧，并且**绕过外层 TLS 直接进 TCP**）
///
/// 下行同理（服务端也会在第一个块前写 16 字节 UUID）。
///
/// ── 为什么 Direct 要绕过外层 TLS ─────────────────────────────────────────
///
/// 这是 XTLS 的 splice 思路：内层本身就是 TLS 1.3，再套一层外层 TLS 是双份
/// 加密。检测到内层 TLS 1.3 后，双方在交接点同时停掉外层 TLS，直接在 TCP 上
/// 搬内层 TLS 记录。所以：
///
///   - 发 Direct 之后必须调用 switcher.switchToRawWrite()
///   - 收到 Direct 之后必须调用 inner.switchToRawReadAndTakeLeftover()，并把
///     返回的剩余字节接在当前缓冲之后（顺序敏感）
///
/// 交接点的字节边界由两端的记录层决定：外层 TLS 的最后一条记录正好在 Direct
/// 块结束处，因此「已解密未读走」和「已读入未解密」的字节都要原样接上。
///
/// ── 状态机 ────────────────────────────────────────────────────────────────
///
/// 与 xray 一致：用 `XtlsFilterTls` 旁路识别内层 TLS，`NumberOfPacketToFilter`
/// 前 8 个块用来判断；内层是 TLS 1.3 时 EnableXtls=true，才允许 Direct。
/// 非 TLS 载荷（例如明文回显）在约 8 个块后发 End，回到不封帧状态。
///
/// 线程模型：所有状态都在内部串行队列上；`send`/`receive` 可从任意线程调用。
final class RealityVision: @unchecked Sendable {
    // xray 的默认 testseed：{900, 500, 900, 256}
    private static let longPaddingThreshold = 900
    private static let longPaddingRandom = 500
    private static let longPaddingBase = 900
    private static let shortPaddingRandom = 256
    /// xray 的 buf.Size 是 8192，扣掉 21 字节块头与边框余量。
    private static let maxChunk = 8171
    static let debug = ProcessInfo.processInfo.environment["RV_DEBUG"] != nil

    /// VLESS 响应头已经在更内层剥掉（VLESSStream），这里拿到的是 vision 业务流。
    private let inner: ProxyStream
    /// vision Direct 切换要落在外层 TLS 上（绕过 TLS 直接读写 TCP）。
    private let switcher: RealityTLSStream
    private let userUUID: [UInt8]
    private let queue: DispatchQueue

    /// 双向共享的流量状态（与 xray 的 TrafficState 对应）
    private var numberOfPacketToFilter = 8
    private var isTLS = false
    private var isTLS12orAbove = false
    private var enableXtls = false
    private var remainingServerHello = -1
    private var cipher: UInt16 = 0

    // 写侧
    private var isPadding = true
    private var writeFramingEnded = false
    private var writeRaw = false
    private var uuidPending: [UInt8]?
    private var writeFailure: Error?

    // 读侧
    private var readRaw = false
    private var readFramingEnded = false
    private var uuidChecked = false
    private var frame = Data()
    private var frameOffset = 0
    private var ready = Data()
    private var readyOffset = 0
    private var innerEOF = false
    private var pendingRead: ((Data?, Bool, Error?) -> Void)?
    private var pendingMax = 0
    private var reading = false
    private var readFailure: Error?

    var onFailure: ((Error) -> Void)?

    init(inner: ProxyStream, switcher: RealityTLSStream, uuid: [UInt8],
         queue: DispatchQueue) {
        self.inner = inner
        self.switcher = switcher
        self.userUUID = uuid
        self.queue = queue
        self.uuidPending = uuid
        // 连接层失败（没有在途 receive 时也要能通知到转发层）
        inner.onFailure = { [weak self] error in
            guard let self else { return }
            self.queue.async {
                guard self.readFailure == nil else { return }
                self.failRead(error)
            }
        }
    }

    // MARK: - 发送

    /// 请求头之后立刻发一个「空内容 + 长 padding」的块：它带出 16 字节 UUID，
    /// 同时把 VLESS 请求头的长度特征藏进 padding（xray 的 sentinel 块）。
    func sendPrelude(completion: @escaping (Error?) -> Void) {
        queue.async {
            guard self.writeFailure == nil else {
                completion(self.writeFailure)
                return
            }
            guard !self.writeFramingEnded, !self.writeRaw else {
                completion(nil)
                return
            }
            let pad = Self.longPaddingBase + Int.random(in: 0..<Self.longPaddingRandom)
            let block = self.padBlock(content: [], command: 0x00, padding: pad)
            self.inner.send(block, completion: completion)
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            if let error = self.writeFailure {
                completion(error)
                return
            }
            if self.writeRaw {
                self.inner.send(data, completion: completion)
                return
            }
            if self.writeFramingEnded {
                self.inner.send(data, completion: completion)
                return
            }
            let (out, switchToRaw) = self.frameOutbound([UInt8](data))
            self.inner.send(out, completion: completion)
            // **必须在 Direct 块写出去之后**再切裸 TCP：块本身仍要走外层 TLS，
            // 切换点就是这条写入的末尾（与 xray 的 WriteMultiBuffer 批次一致）。
            if switchToRaw {
                self.switcher.switchToRawWrite()
            }
        }
    }

    func finishSend() {
        queue.async { self.inner.finishSend() }
    }

    func cancel() {
        queue.async { self.inner.cancel() }
    }

    // MARK: - 写侧封帧

    private func frameOutbound(_ data: [UInt8]) -> (Data, Bool) {
        var out: [UInt8] = []
        var offset = 0
        // 整段若是完整的 TLS 1.3 ApplicationData 记录（含 >8171B 需分片发送的大记录），
        // 在最后一个分片处触发 CommandPaddingDirect / CommandPaddingEnd。
        let wholeIsCompleteAppData = data.count >= 6
            && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03
            && isCompleteRecord(data)
        while offset < data.count {
            let end = min(offset + Self.maxChunk, data.count)
            let chunk = Array(data[offset..<end])
            offset = end
            let isLast = offset >= data.count

            filterTLS(chunk)
            // xray/mihomo：contentLen >= 900 时 padding 必须为 0（不超过 8192B 单块上限）；
            // 仅 contentLen < 900 时按 Vision 规则添加长/短 padding。
            let longPadding = isTLS
            var padding: Int
            if chunk.count >= Self.longPaddingThreshold {
                padding = 0
            } else if longPadding {
                padding = Int.random(in: 0..<Self.longPaddingRandom) + Self.longPaddingBase - chunk.count
            } else {
                padding = Int.random(in: 0..<Self.shortPaddingRandom)
            }
            var command: UInt8 = 0x00
            var stopPadding = false
            let chunkIsCompleteAppData = chunk.count >= 6
                && chunk[0] == 0x17 && chunk[1] == 0x03 && chunk[2] == 0x03
                && isCompleteRecord(chunk)
            if isTLS, (chunkIsCompleteAppData || wholeIsCompleteAppData) {
                if isLast {
                    command = enableXtls ? 0x02 : 0x01
                }
                stopPadding = isLast
            } else if !isTLS12orAbove, numberOfPacketToFilter <= 1 {
                command = 0x01
                stopPadding = true
            }

            if Self.debug {
                print("[vision] tx block cmd=\(command) content=\(chunk.count) padding=\(padding) isLast=\(isLast) isTLS=\(isTLS) enableXtls=\(enableXtls)")
            }
            out += [UInt8](padBlock(content: chunk, command: command, padding: padding))

            if stopPadding {
                isPadding = false
                if command == 0x02 {
                    writeRaw = true
                } else {
                    writeFramingEnded = true
                }
                if offset < data.count {
                    out += Array(data[offset...])
                }
                break
            }
        }
        return (Data(out), writeRaw)
    }

    private func padBlock(content: [UInt8], command: UInt8, padding: Int) -> Data {
        var out: [UInt8] = []
        if let uuid = uuidPending {
            out += Array(uuid.prefix(16))
            uuidPending = nil
        }
        let contentLen = content.count
        let pad = max(0, padding)
        out.append(command)
        out.append(UInt8((contentLen >> 8) & 0xff))
        out.append(UInt8(contentLen & 0xff))
        out.append(UInt8((pad >> 8) & 0xff))
        out.append(UInt8(pad & 0xff))
        out += content
        out += [UInt8](repeating: 0, count: pad)
        return Data(out)
    }

    // MARK: - 接收

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async {
            if self.pendingRead != nil {
                completion(nil, true, DialerError.transport("reality vision 并发读取"))
                return
            }
            if let error = self.readFailure {
                completion(nil, true, error)
                return
            }
            self.pendingRead = completion
            self.pendingMax = maximumLength
            self.pumpRead()
        }
    }

    private func appendReady(_ data: Data) {
        guard !data.isEmpty else { return }
        if readyOffset == ready.count {
            ready = data
            readyOffset = 0
        } else {
            ready.append(data)
        }
    }

    private func compactFrameIfNeeded() {
        if frameOffset == frame.count {
            frame.removeAll(keepingCapacity: true)
            frameOffset = 0
        } else if frameOffset >= 65536 && frameOffset * 2 >= frame.count {
            frame.removeFirst(frameOffset)
            frameOffset = 0
        }
    }

    private func pumpRead() {
        guard let completion = pendingRead else { return }
        let readyAvail = ready.count - readyOffset
        if readyAvail > 0 {
            let chunk: Data
            if readyOffset == 0 && readyAvail <= pendingMax {
                chunk = ready
                ready = Data()
            } else {
                let take = min(readyAvail, pendingMax)
                let start = ready.startIndex + readyOffset
                chunk = Data(ready[start..<(start + take)])
                readyOffset += take
                if readyOffset == ready.count {
                    ready.removeAll(keepingCapacity: true)
                    readyOffset = 0
                } else if readyOffset >= 65536 && readyOffset * 2 >= ready.count {
                    ready.removeFirst(readyOffset)
                    readyOffset = 0
                }
            }
            let finished = (readyOffset == ready.count) && innerEOF
            pendingRead = nil
            pendingMax = 0
            completion(chunk, finished, nil)
            return
        }
        if let error = readFailure {
            pendingRead = nil
            pendingMax = 0
            completion(nil, true, error)
            return
        }
        if innerEOF {
            pendingRead = nil
            pendingMax = 0
            completion(nil, true, nil)
            return
        }
        if reading { return }
        reading = true
        let want = max(pendingMax, 262_144)
        inner.receive(maximumLength: want) { [weak self] data, eof, error in
            guard let self else { return }
            self.queue.async {
                self.reading = false
                if let error {
                    self.failRead(error)
                    return
                }
                if eof { self.innerEOF = true }
                if self.readRaw || self.readFramingEnded {
                    if let data, !data.isEmpty {
                        // 稳态零拷贝直通：无残余 ready 且不超 pendingMax 时直接交付。
                        if self.readyOffset == self.ready.count,
                           let comp = self.pendingRead,
                           data.count <= self.pendingMax {
                            self.pendingRead = nil
                            self.pendingMax = 0
                            comp(data, self.innerEOF, nil)
                            return
                        }
                        self.appendReady(data)
                    }
                    self.pumpRead()
                    return
                }
                if let data, !data.isEmpty {
                    if self.frameOffset == self.frame.count {
                        self.frame = data
                        self.frameOffset = 0
                    } else {
                        self.frame.append(data)
                    }
                }
                self.parseInbound()
                self.pumpRead()
            }
        }
    }

    private func failRead(_ error: Error) {
        readFailure = error
        if let completion = pendingRead {
            pendingRead = nil
            pendingMax = 0
            completion(nil, true, error)
        }
        if let handler = onFailure {
            onFailure = nil
            handler(error)
        }
        inner.cancel()
    }

    private func parseInbound() {
        if readRaw || readFramingEnded {
            let avail = frame.count - frameOffset
            if avail > 0 {
                if frameOffset == 0 {
                    appendReady(frame)
                    frame = Data()
                } else {
                    let s = frame.startIndex + frameOffset
                    appendReady(Data(frame[s..<frame.endIndex]))
                    frame.removeAll(keepingCapacity: true)
                    frameOffset = 0
                }
            }
            return
        }
        if !uuidChecked {
            let avail = frame.count - frameOffset
            guard avail >= 16 else {
                if innerEOF && avail > 0 {
                    failRead(DialerError.transport("reality vision UUID 截断（剩余 \(avail)B）"))
                }
                return
            }
            let base = frame.startIndex + frameOffset
            var uuidMatched = userUUID.count >= 16
            if uuidMatched {
                for i in 0..<16 {
                    if frame[base + i] != userUUID[i] {
                        uuidMatched = false
                        break
                    }
                }
            }
            if !uuidMatched {
                let gotEnd = min(frame.endIndex, base + 32)
                let got = frame[base..<gotEnd].map { String(format: "%02x", $0) }.joined()
                let want = userUUID.map { String(format: "%02x", $0) }.joined()
                failRead(DialerError.transport("reality vision 下行 UUID 不匹配 got=\(got) want=\(want)"))
                return
            }
            frameOffset += 16
            uuidChecked = true
        }
        while frame.count - frameOffset >= 5 {
            let avail = frame.count - frameOffset
            let base = frame.startIndex + frameOffset
            let command = frame[base]
            guard command == 0x00 || command == 0x01 || command == 0x02 else {
                failRead(DialerError.transport("reality vision 未知命令：\(command)"))
                return
            }
            let contentLen = Int(frame[base + 1]) << 8 | Int(frame[base + 2])
            let paddingLen = Int(frame[base + 3]) << 8 | Int(frame[base + 4])
            let total = 5 + contentLen + paddingLen
            guard avail >= total else {
                if innerEOF {
                    failRead(DialerError.transport("reality vision 帧载荷截断（需要 \(total)B，剩余 \(avail)B）"))
                }
                return
            }
            let contentStart = base + 5
            let contentEnd = contentStart + contentLen
            if Self.debug {
                print("[vision] rx block cmd=\(command) content=\(contentLen) padding=\(paddingLen)")
            }
            if numberOfPacketToFilter > 0 {
                filterTLS(Array(frame[contentStart..<contentEnd]))
            }
            if contentLen > 0 {
                appendReady(Data(frame[contentStart..<contentEnd]))
            }
            frameOffset += total
            if command == 0x01 || command == 0x02 {
                if Self.debug {
                    print("[vision] downlink framing ends cmd=\(command)（\(command == 2 ? "切到裸 TCP" : "仍在外层 TLS")）")
                }
                readFramingEnded = true
                let tailAvail = frame.count - frameOffset
                if command == 0x02 {
                    readRaw = true
                    // 先接上已经收到的裸字节，再接外层 TLS 里剩余的字节
                    if tailAvail > 0 {
                        let s = frame.startIndex + frameOffset
                        appendReady(Data(frame[s..<frame.endIndex]))
                    }
                    frame = Data()
                    frameOffset = 0
                    let leftover = switcher.switchToRawReadAndTakeLeftover()
                    if !leftover.isEmpty { appendReady(leftover) }
                } else {
                    if tailAvail > 0 {
                        let s = frame.startIndex + frameOffset
                        appendReady(Data(frame[s..<frame.endIndex]))
                    }
                    frame = Data()
                    frameOffset = 0
                }
                return
            }
        }
        compactFrameIfNeeded()
        let rem = frame.count - frameOffset
        if innerEOF && rem > 0 {
            failRead(DialerError.transport("reality vision 帧头截断（剩余 \(rem)B）"))
        }
    }

    // MARK: - 内层 TLS 识别（xray proxy.XtlsFilterTls 的移植）

    private static let tlsClientHelloPrefix: [UInt8] = [0x16, 0x03]
    private static let tlsServerHelloPrefix: [UInt8] = [0x16, 0x03, 0x03]
    private static let tls13SupportedVersions: [UInt8] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]
    /// 允许切换 Vision Direct 的 TLS 1.3 套件白名单（排除 0 与 0x1305 TLS_AES_128_CCM_8_SHA256）。
    private static let tls13DirectCiphers: Set<UInt16> = [0x1301, 0x1302, 0x1303, 0x1304]

    private func filterTLS(_ data: [UInt8]) {
        guard numberOfPacketToFilter > 0 else { return }
        numberOfPacketToFilter -= 1
        if data.count >= 6 {
            // 在缓冲中查找 ServerHello（通常位于偏移 0，也兼容前置记录合并场景）。
            var shOffset: Int?
            var pos = 0
            while pos + 6 <= data.count {
                if data[pos] == 0x16 && data[pos + 1] == 0x03 && data[pos + 2] == 0x03
                    && data[pos + 5] == 0x02 {
                    shOffset = pos
                    break
                }
                pos += 1
            }
            if let off = shOffset {
                let slice = off == 0 ? data : Array(data[off...])
                remainingServerHello = (Int(slice[3]) << 8 | Int(slice[4])) + 5
                isTLS12orAbove = true
                isTLS = true
                if slice.count >= 79, remainingServerHello >= 79 {
                    let sessionIdLen = Int(slice[43])
                    let cipherOffset = 43 + sessionIdLen + 1
                    if cipherOffset + 1 < slice.count {
                        cipher = UInt16(slice[cipherOffset]) << 8 | UInt16(slice[cipherOffset + 1])
                    }
                }
            } else if data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01 {
                isTLS = true
            }
        }
        if remainingServerHello > 0 {
            let end = min(remainingServerHello, data.count)
            remainingServerHello -= data.count
            if contains(data, Self.tls13SupportedVersions, limit: end) {
                // 仅当套件在已知 TLS 1.3 白名单内时才启用 Direct（避免 cipher == 0 或 0x1305 误开）。
                if Self.tls13DirectCiphers.contains(cipher) { enableXtls = true }
                numberOfPacketToFilter = 0
                return
            } else if remainingServerHello <= 0 {
                numberOfPacketToFilter = 0
                return
            }
        }
        if numberOfPacketToFilter <= 0 { numberOfPacketToFilter = 0 }
    }

    private func contains(_ haystack: [UInt8], _ needle: [UInt8], limit: Int) -> Bool {
        let count = min(limit, haystack.count)
        guard count >= needle.count else { return false }
        var i = 0
        while i + needle.count <= count {
            if Array(haystack[i..<(i + needle.count)]) == needle { return true }
            i += 1
        }
        return false
    }

    /// xray proxy.IsCompleteRecord：整段必须是完整的 TLS 应用数据记录。
    private func isCompleteRecord(_ data: [UInt8]) -> Bool {
        var headerLen = 5
        var recordLen = 0
        var i = 0
        while i < data.count {
            if headerLen > 0 {
                let byte = data[i]
                i += 1
                switch headerLen {
                case 5: if byte != 0x17 { return false }
                case 4: if byte != 0x03 { return false }
                case 3: if byte != 0x03 { return false }
                case 2: recordLen = Int(byte) << 8
                case 1: recordLen |= Int(byte)
                default: break
                }
                headerLen -= 1
            } else if recordLen > 0 {
                let remaining = data.count - i
                if remaining < recordLen { return false }
                i += recordLen
                recordLen = 0
                headerLen = 5
            } else {
                return false
            }
        }
        return headerLen == 5 && recordLen == 0
    }
}

/// 把 ObjC++ 的 REALITY TLS 流适配成 ProxyStream（没有 vision 时直接用）。
final class RealityTLSProxyStream: ProxyStream, @unchecked Sendable {
    private let stream: RealityTLSStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            stream.failureHandler = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(stream: RealityTLSStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.sendBytes(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receiveMaximumLength(UInt(maximumLength)) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

extension RealityVision: ProxyStream {}


// MARK: - REALITY over 任意 ProxyStream（链式拨号 / underlying-proxy）

/// REALITY 跑在一条**已经建立好的** `ProxyStream` 之上（链式拨号 /
/// underlying-proxy）。
///
/// ## 为什么用 socketpair，而不是给引擎加 transport 回调
///
/// `RealityTLS.mm` 的引擎本来就工作在「一个已连接的 fd（非阻塞）+ 读/写
/// 事件源」上：它不关心 fd 是 TCP 还是别的 SOCK_STREAM。所以最薄的接法是把
/// 一条 socketpair 的一端 fd 交给引擎，另一端由本类与前置 `ProxyStream`
/// 对接：引擎的 TLS 记录层 / REALITY 认证 / vision 的 raw 切换一行都不用改，
/// 没有「链式」这个特例分支，未走链式时（host/port 初始化器）也逐字节不变。
///
/// 代价是字节多搬一次（前置流 ↔ socketpair ↔ 引擎），换来的是：
///   - 引擎的全部既有语义（半关闭、背压、vision Direct、错误传播）原样生效；
///   - 前置协议（SOCKS5/HTTP/SS/Trojan/AnyTLS/Snell/VLESS…）只按 `ProxyStream`
///     的通用契约参与，不需要知道 REALITY 存在。
///
/// ## 方向与半关闭
///
///   前置流 --> [bridge] --write--> socketpair --> [引擎] 读
///   前置流 <-- [bridge] <--read--- socketpair <-- [引擎] 写
///
///   - 前置流 EOF（`receive` 的 isDone）  → shutdown(写侧) → 引擎看到 EOF；
///   - 引擎 `finishSend`（shutdown 写侧）→ 本类读到 EOF → 前置流 `finishSend`；
///   - 任何一侧失败 → 取消另一侧，绝不让上层挂死。
///
/// 线程模型：状态全部在内部串行 bridge 队列上；`send`/`receive` 只跟
/// `RealityTLSStream`（内部有自己的串行队列）打交道。
final class RealityOverStream: ProxyStream, @unchecked Sendable {
    /// 给 vision 用：vision 的 Direct 切换直接落在外层 TLS 引擎上。
    let tls: RealityTLSStream

    private let bridge: SocketPairBridge
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var connected = false
    private var terminated = false
    private var pendingFailure: Error?
    private var connectCompletion: ((Result<RealityOverStream, Error>) -> Void)?
    /// 建连期间没有外部强引用（调用方只拿到 completion 里的 self）。
    /// 自持到握手结束，与 ShadowTLSStream/JLSStream 同一套做法：`connect`
    /// 返回即被 ARC 释放的话，socketpair 桥和已经 start 的 dispatch source
    /// 会跟着在异步回调里析构，libdispatch 直接 trap（Release of an
    /// inactive object）。
    private var startupRetain: RealityOverStream?
    private var onFailureStorage: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return onFailureStorage
        }
        set {
            lock.lock()
            onFailureStorage = newValue
            let pending = pendingFailure
            pendingFailure = nil
            lock.unlock()
            if let pending, let newValue {
                queue.async { newValue(pending) }
            }
        }
    }

    private init(tls: RealityTLSStream, bridgeFD: Int32, base: ProxyStream,
                 queue: DispatchQueue) {
        self.tls = tls
        self.queue = queue
        self.bridge = SocketPairBridge(fd: bridgeFD, base: base)
        bridge.onFailure = { [weak self] error in
            guard let self else { return }
            self.queue.async { self.failTerminal(error) }
        }
        bridge.onEngineEOF = { [weak self] in
            guard let self else { return }
            self.queue.async { self.engineClosedWrite() }
        }
        bridge.onBaseEOF = { [weak self] in
            guard let self else { return }
            self.queue.async { self.baseClosedBeforeReady() }
        }
        tls.failureHandler = { [weak self] error in
            guard let self else { return }
            self.queue.async { self.failTerminal(error) }
        }
    }

    /// 在 `base` 上完成 REALITY 握手，成功时回调的流已经可用。
    ///
    /// `base` 必须已经通到**本 REALITY 节点的服务器**（前置代理拨号完成）。
    /// 失败时 `base` 被取消。
    static func connect(base: ProxyStream, sni: String, publicKey: Data,
                        shortId: Data?, alpn: [String]?,
                        queue: DispatchQueue,
                        completion: @escaping @Sendable
                        (Result<RealityOverStream, Error>) -> Void) {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            let error = DialerError.transport(
                "创建 socketpair 失败：\(String(cString: strerror(errno)))")
            base.cancel()
            queue.async { completion(.failure(error)) }
            return
        }
        tuneSocket(fds[0])
        tuneSocket(fds[1])
        let tls = RealityTLSStream(connectedFD: fds[0], sni: sni,
                                   publicKey: publicKey, shortId: shortId,
                                   alpn: alpn)
        let stream = RealityOverStream(tls: tls, bridgeFD: fds[1], base: base,
                                       queue: queue)
        stream.startConnect(completion)
    }

    private static func tuneSocket(_ fd: Int32) {
        // 与引擎侧一致：对端关闭时不要让 EPIPE 变成 SIGPIPE。
        var one: Int32 = 1
        let oneLen = socklen_t(MemoryLayout<Int32>.size)
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, oneLen)
        var bufSize: Int32 = 1024 * 1024
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, oneLen)
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, oneLen)
    }

    private func startConnect(_ completion: @escaping
                              (Result<RealityOverStream, Error>) -> Void) {
        lock.lock()
        connectCompletion = completion
        startupRetain = self
        lock.unlock()
        bridge.start()
        tls.whenReady { [weak self] error in
            guard let self else { return }
            self.queue.async {
                self.lock.lock()
                self.startupRetain = nil
                self.lock.unlock()
                if let error {
                    self.failTerminal(error)
                    return
                }
                self.lock.lock()
                self.connected = true
                let completion = self.connectCompletion
                self.connectCompletion = nil
                self.lock.unlock()
                completion?(.success(self))
            }
        }
    }

    /// 唯一的终止出口：握手期间把错误交给 connectComplection，握手之后
    /// 交给 `onFailure`；两条路都只会走一次，并且会取消另一侧。
    private func failTerminal(_ error: Error) {
        lock.lock()
        guard !terminated else { lock.unlock(); return }
        terminated = true
        let wasConnected = connected
        let completion = connectCompletion
        connectCompletion = nil
        let handler = onFailureStorage
        if handler == nil, wasConnected { pendingFailure = error }
        lock.unlock()
        bridge.cancel()
        tls.cancel()
        if !wasConnected {
            completion?(.failure(error))
        } else if let handler {
            queue.async { handler(error) }
        }
    }

    /// 前置流在 REALITY 握手完成前 EOF：说明前置代理拒绝/认证失败或断线。
    /// 立刻明确失败，不等引擎 15s 握手超时。
    private func baseClosedBeforeReady() {
        lock.lock()
        let isConnected = connected
        let isTerminated = terminated
        lock.unlock()
        guard !isConnected, !isTerminated else { return }
        failTerminal(DialerError.transport(
            "前置流在 REALITY 握手完成前关闭（前置代理拒绝/认证失败或断线）"))
    }

    /// 引擎关闭了写侧（`finishSend` 之后）：把半关闭传给前置流；读侧继续。
    private func engineClosedWrite() {
        lock.lock()
        let isConnected = connected
        let isTerminated = terminated
        lock.unlock()
        guard isConnected, !isTerminated else { return }
        bridge.forwardFinishSend()
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        tls.sendBytes(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        tls.receiveMaximumLength(UInt(maximumLength)) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() {
        tls.finishSend()
    }

    func cancel() {
        lock.lock()
        guard !terminated else { lock.unlock(); return }
        terminated = true
        connectCompletion = nil
        startupRetain = nil
        lock.unlock()
        bridge.cancel()
        tls.cancel()
    }
}

/// 前置 `ProxyStream` 与 socketpair 一端 fd 之间的双向搬运。
///
/// 只在内部串行队列上改状态。两条方向各自保持「至多一个在途操作」：
///   - 前置 → fd：未写完的字节留在 outbox，写不动就挂起写事件源；
///   - fd → 前置：一次只挂一个 `send`，在途时挂起读事件源（前置写不动时
///     背压经 socketpair 传回引擎）。
private final class SocketPairBridge: @unchecked Sendable {
    private static let chunk = 256 * 1024
    /// 前置方向最多攒这么多还没写进 fd 的字节（避免前置狂读时内存无界）。
    private static let maxOutbox = 1024 * 1024

    private let fd: Int32
    private let base: ProxyStream
    private let io = DispatchQueue(label: "com.alick.flame.reality.bridge")
    private var readSource: DispatchSourceRead?
    private var readSuspended = false
    private var writeSource: DispatchSourceWrite?
    private var writeSuspended = true
    private var outbox = Data()
    private var outboxOffset = 0
    private var readBuf = [UInt8](repeating: 0, count: SocketPairBridge.chunk)
    private var baseReceiveInFlight = false
    private var baseSendInFlight = false
    private var baseEOF = false
    private var fdEOF = false
    private var shutdownWritten = false
    private var finished = false
    private var pendingBaseData: Data?

    var onFailure: ((Error) -> Void)?
    /// 引擎关闭写侧（fd 读到 EOF）。只在引擎主动 finishSend 时出现。
    var onEngineEOF: (() -> Void)?
    /// 前置流读侧 EOF（半关闭）。握手阶段收到即明确失败。
    var onBaseEOF: (() -> Void)?

    init(fd: Int32, base: ProxyStream) {
        self.fd = fd
        self.base = base
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)
    }

    // MARK: - 生命周期

    func start() {
        io.async { self.startOnQueue() }
    }

    private func startOnQueue() {
        guard !finished else { return }
        base.onFailure = { [weak self] error in
            self?.io.async { self?.fail(error) }
        }
        let read = DispatchSource.makeReadSource(fileDescriptor: fd, queue: io)
        read.setEventHandler { [weak self] in self?.onFDReadable() }
        readSource = read
        read.resume()
        let write = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: io)
        write.setEventHandler { [weak self] in self?.flushToFD() }
        // DispatchSource 创建即挂起：第一次写不动时再 resume。
        writeSource = write
        requestBaseRead()
    }

    func cancel() {
        io.async { self.cancelOnQueue() }
    }

    private func cancelOnQueue() {
        guard !finished else { return }
        finished = true
        teardownSources()
        base.cancel()
    }

    private func fail(_ error: Error) {
        guard !finished else { return }
        finished = true
        teardownSources()
        base.cancel()
        onFailure?(error)
    }

    private func teardownSources() {
        if let read = readSource {
            readSource = nil
            if readSuspended { readSuspended = false; read.resume() }
            read.cancel()
        }
        if let write = writeSource {
            writeSource = nil
            if writeSuspended { writeSuspended = false; write.resume() }
            write.cancel()
        }
        if fd >= 0 { close(fd) }
        pendingBaseData = nil
        outbox = Data()
        outboxOffset = 0
    }

    // MARK: - 前置流 -> fd

    private func requestBaseRead() {
        guard !finished, !baseReceiveInFlight, !baseEOF else { return }
        guard outbox.count - outboxOffset <= Self.maxOutbox / 2 else { return }
        baseReceiveInFlight = true
        base.receive(maximumLength: Self.chunk) { [weak self] data, eof, error in
            guard let self else { return }
            self.io.async {
                self.baseReceiveInFlight = false
                guard !self.finished else { return }
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty {
                    if self.outboxOffset == self.outbox.count {
                        self.outbox = data
                        self.outboxOffset = 0
                    } else {
                        self.outbox.append(data)
                    }
                }
                if eof {
                    self.baseEOF = true
                    self.onBaseEOF?()
                }
                self.flushToFD()
            }
        }
    }

    private func flushToFD() {
        guard !finished else { return }
        while outboxOffset < outbox.count {
            let wrote: Int = outbox.withUnsafeBytes { raw -> Int in
                guard let pointer = raw.baseAddress else { return 0 }
                return write(fd, pointer + outboxOffset, raw.count - outboxOffset)
            }
            if wrote > 0 {
                outboxOffset += wrote
                continue
            }
            if wrote < 0, errno == EAGAIN || errno == EWOULDBLOCK {
                if let writeSource, writeSuspended {
                    writeSuspended = false
                    writeSource.resume()
                }
                return
            }
            if wrote == 0 {
                // AF_UNIX 流式套接字写 0 字节不会发生；按失败处理避免死循环。
                fail(DialerError.transport("REALITY 链式桥写 socketpair 返回 0"))
                return
            }
            fail(DialerError.transport(
                "REALITY 链式桥写 socketpair 失败：\(String(cString: strerror(errno)))"))
            return
        }
        // 全部写完：释放缓冲、写事件源重新挂起、必要时半关闭、继续读前置。
        if outboxOffset == outbox.count {
            outbox = Data()
            outboxOffset = 0
            if let writeSource, !writeSuspended {
                writeSuspended = true
                writeSource.suspend()
            }
        }
        if baseEOF, !shutdownWritten {
            shutdownWritten = true
            shutdown(fd, SHUT_WR)
        }
        requestBaseRead()
    }

    // MARK: - fd -> 前置流

    private func onFDReadable() {
        guard !finished, !fdEOF else { return }
        let n = readBuf.withUnsafeMutableBytes { raw -> Int in
            guard let pointer = raw.baseAddress else { return 0 }
            return read(fd, pointer, raw.count)
        }
        if n > 0 {
            let data = readBuf.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: n) }
            if baseSendInFlight {
                if pendingBaseData != nil {
                    pendingBaseData!.append(data)
                } else {
                    pendingBaseData = data
                }
                return
            }
            sendToBase(data)
            return
        }
        if n == 0 {
            // 引擎关闭了写侧（正常 finishSend）或整条连接已取消。
            fdEOF = true
            cancelReadSource()
            onEngineEOF?()
            return
        }
        if errno == EAGAIN || errno == EWOULDBLOCK { return }
        fail(DialerError.transport(
            "REALITY 链式桥读 socketpair 失败：\(String(cString: strerror(errno)))"))
    }

    private func sendToBase(_ data: Data) {
        baseSendInFlight = true
        suspendReadSource()
        base.send(data) { [weak self] error in
            guard let self else { return }
            self.io.async {
                self.baseSendInFlight = false
                guard !self.finished else { return }
                if let error {
                    self.fail(error)
                    return
                }
                if let pending = self.pendingBaseData {
                    self.pendingBaseData = nil
                    self.sendToBase(pending)
                    return
                }
                if !self.fdEOF { self.resumeReadSource() }
            }
        }
    }

    private func suspendReadSource() {
        guard let readSource, !readSuspended else { return }
        readSuspended = true
        readSource.suspend()
    }

    private func resumeReadSource() {
        guard let readSource, readSuspended else { return }
        readSuspended = false
        readSource.resume()
    }

    private func cancelReadSource() {
        guard let read = readSource else { return }
        readSource = nil
        if readSuspended { readSuspended = false; read.resume() }
        read.cancel()
    }

    /// 引擎半关闭写侧：把 EOF 传给前置流（读侧继续可用）。
    func forwardFinishSend() {
        io.async {
            guard !self.finished else { return }
            self.base.finishSend()
        }
    }
}
