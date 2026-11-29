import Foundation

/// ShadowQuic UDP 的两种承载。协议依据：mihomo `transport/shadowquic`（v1.19.34）。
///
/// 公共部分：一条双向控制流承载「SOCKS5 目标地址 + u16 id」映射
/// （`WriteUDPControl` / `ReadUDPControl`），关联命令字决定数据走哪条路：
///
///   - `CommandAssociateDatagram`（0x03，mihomo 默认）：数据走 QUIC DATAGRAM
///     （RFC 9221），载荷 = u16 大端 id + UDP payload（`EncodeDatagram`）；
///   - `CommandAssociateStream`（0x04，`udp-over-stream: true`）：每个方向各开
///     单向流，首 2 字节是 id，之后每包 `u16 len + payload`
///     （`WritePacketStreamHeader` / `WritePacketStreamPayload`）。
///
/// 控制流上的映射两个方向都有：客户端写「目标地址 + 自己发送用的 id」，
/// 服务端写「目标地址 + 服务端回包用的 id」。DATAGRAM 模式下回包 id 必须先
/// 经控制流通告，客户端据此把数据报分发给对应关联。

/// 基于回调的 SwiftQUICStream 的同步读写工具（控制流/单向流都在专用线程串行使用）。
private enum SQStreamIO {
    /// 打开 UDP 关联控制流（command 0x03/0x04 + UnspecifiedAddr 0.0.0.0:0）。
    static func openAssociation(_ conn: ShadowQUICConnection,
                                overStream: Bool) -> SwiftQUICStream? {
        syncOpen({ completion in
            conn.openUDPAssociation(overStream: overStream, completion: completion)
        }, label: "控制流")
    }

    /// 打开客户端→服务端的单向流（udp-over-stream 数据流）。
    static func openUniStream(_ conn: ShadowQUICConnection) -> SwiftQUICStream? {
        syncOpen({ completion in conn.openUniStream(completion: completion) },
                 label: "单向流")
    }

    private static func syncOpen(
        _ start: (@escaping (SwiftQUICStream?, Error?) -> Void) -> Void,
        label: String
    ) -> SwiftQUICStream? {
        let sem = DispatchSemaphore(value: 0)
        let box = SQStreamBox<(SwiftQUICStream?, Error?)>((nil, nil))
        start { stream, error in
            box.set((stream, error))
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 20) == .success else {
            SDPDialerLog.log("shadowquic udp 打开\(label)超时")
            return nil
        }
        let (stream, error) = box.get
        if let error {
            SDPDialerLog.log("shadowquic udp 打开\(label)失败: \(error.localizedDescription)")
        }
        return stream
    }

    static func send(_ stream: SwiftQUICStream, _ data: Data,
                     timeout: TimeInterval = 15) -> Error? {
        let sem = DispatchSemaphore(value: 0)
        let box = SQStreamBox<Error?>(nil)
        stream.send(data) { error in
            box.set(error)
            sem.signal()
        }
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            return DialerError.transport("shadowquic udp 发送超时")
        }
        return box.get
    }

    static func readExactly(_ stream: SwiftQUICStream, _ n: Int) -> Data? {
        guard n > 0 else { return Data() }
        var out = Data()
        while out.count < n {
            let sem = DispatchSemaphore(value: 0)
            let box = SQStreamBox<(Data?, Bool, Error?)>((nil, false, nil))
            stream.receive(maximumLength: n - out.count) { data, eof, error in
                box.set((data, eof, error))
                sem.signal()
            }
            sem.wait()
            let (data, eof, error) = box.get
            if error != nil { return nil }
            if let data, !data.isEmpty {
                out.append(data)
                continue
            }
            if eof { return nil }
        }
        return out
    }

    /// 从控制流读一个 SOCKS5 地址（ATYP + 地址 + 端口），返回 "host:port"。
    static func readSocksAddress(_ stream: SwiftQUICStream) -> String? {
        guard let atypData = readExactly(stream, 1) else { return nil }
        let atyp = [UInt8](atypData)[0]
        let host: String
        switch atyp {
        case 0x01:
            guard let raw = readExactly(stream, 4) else { return nil }
            host = [UInt8](raw).map(String.init).joined(separator: ".")
        case 0x03:
            guard let lengthData = readExactly(stream, 1) else { return nil }
            let length = Int([UInt8](lengthData)[0])
            guard let raw = readExactly(stream, length),
                  let text = String(data: raw, encoding: .utf8) else { return nil }
            host = text
        case 0x04:
            guard let raw = readExactly(stream, 16) else { return nil }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: raw) }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buffer, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buffer)
        default:
            return nil
        }
        guard let portBytes = readExactly(stream, 2) else { return nil }
        let port = Int(portBytes[portBytes.startIndex]) << 8
            | Int(portBytes[portBytes.startIndex + 1])
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }
}

// MARK: - udp-over-stream（CommandAssociateStream 0x04）

/// ShadowQuic 的 UDP over stream 承载（`CommandAssociateStream`，0x04）。
///
/// 控制流（双向）写「SOCKS5 目标地址 + u16 id」；数据走单向流：
///
///     客户端 → 服务端：u16 id 头，之后每包 u16 len + payload
///     服务端 → 客户端：服务端为每个目标新开一条单向流，首 2 字节是 id，
///                      之后同样是 u16 len + payload
///
/// 与 mihomo `udpModeStream`（`udp-over-stream: true`）一致。
final class ShadowQUICUDPTransport: UDPFlowTransport, @unchecked Sendable {
    let id: UInt16
    private let conn: ShadowQUICConnection
    private let control: SwiftQUICStream
    private let allocateID: @Sendable () -> UInt16
    /// 控制流读到服务端回包 id 时回调（服务端为下行单向流分配的 id）。
    private let onServerID: (UInt16) -> Void
    private let onClose: () -> Void

    private let state = NSCondition()
    private var replies: [(payload: Data, address: String)] = []
    private var repliesHead = 0
    private var closed = false
    /// 支持多条并发入站单向流（不同目标各自对应一条下行流），单条流 EOF 不拆整条 UDP 关联。
    private var incomingStreams: [UInt64: SwiftQUICStream] = [:]
    private var nextIncomingKey: UInt64 = 1
    /// 服务端控制流上报的 serverID → 真实源地址（IPv6 已带方括号）。
    private var serverAddresses: [UInt16: String] = [:]
    /// 多目标上行映射："(host):(port)" → (sendID, uniStream)。
    private var targetStreams: [String: (id: UInt16, stream: SwiftQUICStream)] = [:]
    private let defaultAddress: String
    /// 控制流读取是长期阻塞循环，必须和数据流读取分开队列，
    /// 否则 attachIncoming 排在同一条串行队列上永远轮不到。
    private let controlQueue = DispatchQueue(label: "shadowquic.udp.control")
    private let sendLock = NSLock()

    private init(conn: ShadowQUICConnection, control: SwiftQUICStream,
                 dataStream: SwiftQUICStream, id: UInt16,
                 host: String, port: UInt16,
                 allocateID: @escaping @Sendable () -> UInt16,
                 onServerID: @escaping (UInt16) -> Void,
                 onClose: @escaping () -> Void) {
        self.conn = conn
        self.control = control
        self.id = id
        self.allocateID = allocateID
        self.onServerID = onServerID
        self.onClose = onClose
        let formatted = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        self.defaultAddress = formatted
        self.targetStreams[formatted] = (id, dataStream)
    }

    /// 建立关联：控制流 + 初始上行单向流，并写入目标地址映射与 id 头。
    /// 调用方须先注册 udpRegistry，再显式调用 `startControlRead()`。
    static func make(conn: ShadowQUICConnection, id: UInt16, host: String, port: UInt16,
                     allocateID: @escaping @Sendable () -> UInt16,
                     onServerID: @escaping (UInt16) -> Void,
                     onClose: @escaping () -> Void) -> ShadowQUICUDPTransport? {
        guard let control = SQStreamIO.openAssociation(conn, overStream: true),
              let dataStream = SQStreamIO.openUniStream(conn) else { return nil }
        let transport = ShadowQUICUDPTransport(
            conn: conn, control: control, dataStream: dataStream, id: id,
            host: host, port: port, allocateID: allocateID,
            onServerID: onServerID, onClose: onClose)
        guard transport.writeControl(host: host, port: port, sendID: id) else {
            control.cancel()
            dataStream.cancel()
            return nil
        }
        var header = Data()
        header.append(UInt8(id >> 8))
        header.append(UInt8(id & 0xFF))
        if let error = SQStreamIO.send(dataStream, header) {
            SDPDialerLog.log("shadowquic udp id 头写入失败: \(error)")
            control.cancel()
            dataStream.cancel()
            return nil
        }
        return transport
    }

    /// 读控制流：服务端为下行单向流分配 id 时先写「目标地址 + u16 id」。
    /// 不读的话，下行单向流首个 id 是服务端自己的 id，客户端无从对应。
    func startControlRead() {
        controlQueue.async { [weak self] in
            guard let self else { return }
            while true {
                guard let address = SQStreamIO.readSocksAddress(self.control),
                      let idBytes = SQStreamIO.readExactly(self.control, 2) else { break }
                let bytes = [UInt8](idBytes)
                let serverID = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
                self.state.lock()
                let isClosed = self.closed
                if !isClosed {
                    self.serverAddresses[serverID] = address
                }
                self.state.unlock()
                if isClosed { return }
                SDPDialerLog.log("shadowquic udp 下行映射 id=\(serverID) \(address)")
                self.onServerID(serverID)
            }
            // 控制流结束：服务端关闭关联/连接断开，唤醒 receive() 收尾。
            self.close()
        }
    }

    private func writeControl(host: String, port: UInt16, sendID: UInt16) -> Bool {
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return false
        }
        var frame = Data(address)
        frame.append(UInt8(sendID >> 8))
        frame.append(UInt8(sendID & 0xFF))
        if let error = SQStreamIO.send(control, frame) {
            SDPDialerLog.log("shadowquic udp 控制帧写入失败: \(error)")
            return false
        }
        return true
    }

    // MARK: UDPFlowTransport

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard payload.count <= 65535 else {
            return DialerError.badConfig("shadowquic UDP 载荷过大（\(payload.count)B）")
        }
        if isClosed { return nil }
        var frame = Data(capacity: 2 + payload.count)
        var lenHdr: (UInt8, UInt8) = (UInt8((payload.count >> 8) & 0xFF), UInt8(payload.count & 0xFF))
        withUnsafeBytes(of: &lenHdr) { frame.append(contentsOf: $0) }
        frame.append(payload)
        sendLock.lock()
        if isClosed {
            sendLock.unlock()
            return nil
        }
        let key = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        let stream: SwiftQUICStream
        if let existing = targetStreams[key] {
            stream = existing.stream
        } else {
            let newID = allocateID()
            guard writeControl(host: host, port: port, sendID: newID),
                  let newStream = SQStreamIO.openUniStream(conn) else {
                sendLock.unlock()
                let err = DialerError.transport("shadowquic UDP 新目标流打开失败 \(key)")
                fail(err)
                return err
            }
            var header = Data()
            header.append(UInt8(newID >> 8))
            header.append(UInt8(newID & 0xFF))
            if let err = SQStreamIO.send(newStream, header, timeout: 10) {
                sendLock.unlock()
                newStream.cancel()
                fail(err)
                return err
            }
            targetStreams[key] = (newID, newStream)
            stream = newStream
        }
        if let error = SQStreamIO.send(stream, frame, timeout: 10) {
            sendLock.unlock()
            fail(error)
            return error
        }
        sendLock.unlock()
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        state.lock()
        while repliesHead >= replies.count && !closed {
            state.wait()
        }
        guard repliesHead < replies.count else {
            state.unlock()
            return nil
        }
        let item = replies[repliesHead]
        replies[repliesHead] = (Data(), "")
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        state.unlock()
        return item
    }

    func close() {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        closed = true
        let streams = Array(incomingStreams.values)
        incomingStreams.removeAll()
        state.broadcast()
        state.unlock()
        sendLock.lock()
        let outStreams = targetStreams.values.map { $0.stream }
        targetStreams.removeAll()
        sendLock.unlock()
        for s in streams { s.cancel() }
        for s in outStreams { s.cancel() }
        control.cancel()
        onClose()
    }

    // MARK: 下行

    /// 服务端为某个目标新开的单向流；首 2 字节 id 已由拨号器读掉。
    func attachIncoming(_ stream: SwiftQUICStream, serverID: UInt16) {
        state.lock()
        if closed {
            state.unlock()
            stream.cancel()
            return
        }
        let key = nextIncomingKey
        nextIncomingKey &+= 1
        incomingStreams[key] = stream
        state.unlock()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.readLoop(stream, key: key, serverID: serverID)
        }
    }

    private func readLoop(_ stream: SwiftQUICStream, key: UInt64, serverID: UInt16) {
        var rxBuf = Data()
        var rxOffset = 0
        while true {
            let sem = DispatchSemaphore(value: 0)
            let box = SQStreamBox<(Data?, Bool, Error?)>((nil, false, nil))
            stream.receive(maximumLength: 262_144) { data, eof, error in
                box.set((data, eof, error))
                sem.signal()
            }
            sem.wait()
            let (data, eof, error) = box.get
            if error != nil { break }
            if let data, !data.isEmpty {
                if rxOffset == rxBuf.count {
                    rxBuf = data
                    rxOffset = 0
                } else {
                    rxBuf.append(data)
                }
                var batch: [Data] = []
                while rxBuf.count - rxOffset >= 2 {
                    let base = rxBuf.startIndex + rxOffset
                    let length = Int(rxBuf[base]) << 8 | Int(rxBuf[base + 1])
                    guard rxBuf.count - rxOffset >= 2 + length else { break }
                    let payload: Data = length == 0
                        ? Data()
                        : Data(rxBuf[(base + 2)..<(base + 2 + length)])
                    rxOffset += 2 + length
                    batch.append(payload)
                }
                if rxOffset == rxBuf.count {
                    if !rxBuf.isEmpty {
                        rxBuf = Data()
                        rxOffset = 0
                    }
                } else if rxOffset >= 65_536 && rxOffset * 2 >= rxBuf.count {
                    rxBuf.removeFirst(rxOffset)
                    rxOffset = 0
                }
                if !batch.isEmpty {
                    state.lock()
                    if closed {
                        state.unlock()
                        return
                    }
                    let addr = serverAddresses[serverID] ?? defaultAddress
                    for payload in batch {
                        if replies.count - repliesHead >= 1024 {
                            replies[repliesHead] = (Data(), "")
                            repliesHead += 1
                            if repliesHead >= 64 && repliesHead * 2 >= replies.count {
                                replies.removeFirst(repliesHead)
                                repliesHead = 0
                            }
                        }
                        replies.append((payload, addr))
                    }
                    state.signal()
                    state.unlock()
                }
            }
            if eof { break }
        }
        // 单条入站单向流 EOF 仅清理该流，不拆整条 UDP 关联。
        state.lock()
        incomingStreams.removeValue(forKey: key)
        state.unlock()
        stream.cancel()
    }

    private var isClosed: Bool {
        state.lock(); defer { state.unlock() }
        return closed
    }

    private func fail(_ error: Error) {
        SDPDialerLog.log("shadowquic udp 失败: \(error)")
        close()
    }
}

// MARK: - DATAGRAM（CommandAssociateDatagram 0x03）

/// ShadowQuic 的 QUIC DATAGRAM 承载（`CommandAssociateDatagram`，0x03）。
///
/// 控制流（双向）写「SOCKS5 目标地址 + u16 id」：
///   - 客户端写自己发送用的 id，随后发 DATAGRAM = u16 id + payload；
///   - 服务端回包前先把「目标地址 + 服务端回包 id」写回控制流，再发 DATAGRAM。
///
/// DATAGRAM 不可靠、不分片：载荷超过协商的 `max_datagram_frame_size`
/// （RFC 9221 transport parameter）时明确报错，与上游 quic-go 的
/// `DatagramTooLargeError` 语义一致，不做截断或应用层分片。
final class ShadowQUICDatagramTransport: UDPFlowTransport, @unchecked Sendable {
    let id: UInt16
    private let conn: ShadowQUICConnection
    private let control: SwiftQUICStream
    private let allocateID: @Sendable () -> UInt16
    private let onClose: () -> Void
    /// 单个 UDP payload 的上限（已扣掉 u16 id 头）。
    let maxPayloadSize: Int

    private let state = NSCondition()
    private var replies: [(payload: Data, address: String)] = []
    private var repliesHead = 0
    private var closed = false
    /// 服务端分配的回包 id（控制流上通告），关闭时全部注销。
    private var routeIDs: Set<UInt16> = []
    /// 多目标上行映射："(host):(port)" → sendID。
    private var targetSendIDs: [String: UInt16] = [:]
    private let controlQueue = DispatchQueue(label: "shadowquic.udp.datagram.control")
    private let sendLock = NSLock()

    private init(conn: ShadowQUICConnection, control: SwiftQUICStream, id: UInt16,
                 host: String, port: UInt16, maxPayloadSize: Int,
                 allocateID: @escaping @Sendable () -> UInt16,
                 onClose: @escaping () -> Void) {
        self.conn = conn
        self.control = control
        self.id = id
        self.maxPayloadSize = maxPayloadSize
        self.allocateID = allocateID
        self.onClose = onClose
        let formatted = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        self.targetSendIDs[formatted] = id
    }

    /// 建立 DATAGRAM 关联。对端没有启用 DATAGRAM 时返回 nil 并记录原因
    /// （调用方拿不到 transport 会立即失败，不会挂死）。
    /// 调用方须先注册 udpRegistry，再显式调用 `startControlRead()`。
    static func make(conn: ShadowQUICConnection, id: UInt16, host: String,
                     port: UInt16,
                     allocateID: @escaping @Sendable () -> UInt16,
                     onClose: @escaping () -> Void)
        -> ShadowQUICDatagramTransport? {
        // 上限来自对端 transport parameter，必须等握手完成才可信。
        if let error = conn.waitForHandshake() {
            SDPDialerLog.log("shadowquic DATAGRAM 不可用：\(error.localizedDescription)")
            return nil
        }
        let frameLimit = conn.datagramPayloadLimit
        guard frameLimit > 0 else {
            SDPDialerLog.log("shadowquic DATAGRAM 不可用：服务端未启用 DATAGRAM"
                + "（transport parameter max_datagram_frame_size=0），"
                + "需要服务端 EnableDatagrams 或改用 udp-over-stream=true")
            return nil
        }
        guard frameLimit > 2 else {
            SDPDialerLog.log("shadowquic DATAGRAM 不可用：对端 frame 上限 \(frameLimit)B"
                + " 放不下 u16 id 头")
            return nil
        }
        guard let control = SQStreamIO.openAssociation(conn, overStream: false) else {
            return nil
        }
        let transport = ShadowQUICDatagramTransport(
            conn: conn, control: control, id: id, host: host, port: port,
            maxPayloadSize: frameLimit - 2, allocateID: allocateID, onClose: onClose)
        guard transport.writeControl(host: host, port: port, sendID: id) else {
            control.cancel()
            return nil
        }
        return transport
    }

    private func writeControl(host: String, port: UInt16, sendID: UInt16) -> Bool {
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return false
        }
        var frame = Data(address)
        frame.append(UInt8(sendID >> 8))
        frame.append(UInt8(sendID & 0xFF))
        if let error = SQStreamIO.send(control, frame) {
            SDPDialerLog.log("shadowquic DATAGRAM 控制帧写入失败: \(error)")
            return false
        }
        return true
    }

    // MARK: UDPFlowTransport

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard payload.count <= maxPayloadSize else {
            let message = "shadowquic DATAGRAM 载荷 \(payload.count)B 超过协商上限"
                + " \(maxPayloadSize)B（u16 id 头 2B + payload；"
                + "DATAGRAM 必须放进单个 QUIC 包，协议不分片，不做截断）"
            SDPDialerLog.log(message)
            return DialerError.transport(message)
        }
        if isClosed { return nil }
        sendLock.lock()
        defer { sendLock.unlock() }
        if isClosed { return nil }
        let key = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        let sendID: UInt16
        if let existing = targetSendIDs[key] {
            sendID = existing
        } else {
            let allocated = allocateID()
            guard writeControl(host: host, port: port, sendID: allocated) else {
                let err = DialerError.transport("shadowquic DATAGRAM 新目标映射写入失败 \(key)")
                fail(err)
                return err
            }
            targetSendIDs[key] = allocated
            sendID = allocated
        }
        var frame = Data()
        frame.reserveCapacity(payload.count + 2)
        frame.append(UInt8(sendID >> 8))
        frame.append(UInt8(sendID & 0xFF))
        frame.append(payload)
        let sem = DispatchSemaphore(value: 0)
        let box = SQStreamBox<Error?>(nil)
        conn.sendDatagram(frame) { error in
            box.set(error)
            sem.signal()
        }
        if sem.wait(timeout: .now() + 10) == .timedOut {
            fail(DialerError.transport("shadowquic DATAGRAM 发送超时"))
            return DialerError.transport("shadowquic DATAGRAM 发送超时")
        }
        if let error = box.get {
            fail(error)
            return error
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        state.lock()
        while repliesHead >= replies.count && !closed {
            state.wait()
        }
        guard repliesHead < replies.count else {
            state.unlock()
            return nil
        }
        let item = replies[repliesHead]
        replies[repliesHead] = (Data(), "")
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        state.unlock()
        return item
    }

    func close() {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        closed = true
        let ids = routeIDs
        routeIDs.removeAll()
        state.broadcast()
        state.unlock()
        for routeID in ids {
            conn.unregisterDatagramRoute(id: routeID)
        }
        control.cancel()
        onClose()
    }

    // MARK: 下行

    /// 控制流读取循环：服务端每发一个新目标回包，先写「地址 + u16 id」。
    /// 读到后把该 id 注册到连接级 DATAGRAM 路由器。
    func startControlRead() {
        controlQueue.async { [weak self] in
            self?.readControlLoop()
        }
    }

    private func readControlLoop() {
        while true {
            guard let address = SQStreamIO.readSocksAddress(control),
                  let idBytes = SQStreamIO.readExactly(control, 2) else { break }
            let bytes = [UInt8](idBytes)
            let serverID = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
            state.lock()
            if closed {
                state.unlock()
                return
            }
            routeIDs.insert(serverID)
            state.unlock()
            conn.registerDatagramRoute(id: serverID) { [weak self] payload in
                guard let self else { return }
                guard let payload else {
                    self.close()
                    return
                }
                self.appendReply(payload, address: address)
            }
            SDPDialerLog.log("shadowquic DATAGRAM 下行映射 id=\(serverID) \(address)")
        }
        // 控制流结束（服务端关闭关联/连接断开）：唤醒 receive() 收尾。
        close()
    }

    private func appendReply(_ payload: Data, address: String) {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        if replies.count - repliesHead >= 1024 {
            replies[repliesHead] = (Data(), "")
            repliesHead += 1
            if repliesHead >= 64 && repliesHead * 2 >= replies.count {
                replies.removeFirst(repliesHead)
                repliesHead = 0
            }
        }
        replies.append((payload, address))
        state.signal()
        state.unlock()
    }

    private var isClosed: Bool {
        state.lock(); defer { state.unlock() }
        return closed
    }

    private func fail(_ error: Error) {
        SDPDialerLog.log("shadowquic DATAGRAM 失败: \(error)")
        close()
    }
}

/// 自检/回调里跨线程传值用的最小盒子。
private final class SQStreamBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) { self.value = value }

    var get: T {
        lock.lock(); defer { lock.unlock() }
        return value
    }

    func set(_ newValue: T) {
        lock.lock(); value = newValue; lock.unlock()
    }
}
