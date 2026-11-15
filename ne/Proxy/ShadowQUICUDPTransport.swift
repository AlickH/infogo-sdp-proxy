import Foundation

/// ShadowQuic 的 UDP 承载（`CommandAssociateStream`，0x04）。
///
/// 控制流（双向）写「SOCKS5 目标地址 + u16 id」；数据走单向流：
///
///     客户端 → 服务端：u16 id 头，之后每包 u16 len + payload
///     服务端 → 客户端：服务端为每个目标新开一条单向流，首 2 字节是 id，
///                      之后同样是 u16 len + payload
///
/// 与 mihomo transport/shadowquic 的 udpModeStream 一致；DATAGRAM 模式
/// 不在原生实现范围内（服务端默认 stream 模式）。
final class ShadowQUICUDPTransport: UDPFlowTransport, @unchecked Sendable {
    let id: UInt16
    private let conn: ShadowQUICConnection
    private let control: SwiftQUICStream
    private let dataStream: SwiftQUICStream
    private let targetHost: String
    private let targetPort: UInt16
    private let onClose: () -> Void

    private let state = NSCondition()
    private var replies: [Data] = []
    private var closed = false
    private var incoming: SwiftQUICStream?
    private let readQueue = DispatchQueue(label: "shadowquic.udp.read")
    private let sendLock = NSLock()

    private init(conn: ShadowQUICConnection, control: SwiftQUICStream,
                 dataStream: SwiftQUICStream, id: UInt16,
                 host: String, port: UInt16, onClose: @escaping () -> Void) {
        self.conn = conn
        self.control = control
        self.dataStream = dataStream
        self.id = id
        self.targetHost = host
        self.targetPort = port
        self.onClose = onClose
    }

    /// 建立关联：控制流 + 上行单向流，并写入目标地址映射与 id 头。
    static func make(conn: ShadowQUICConnection, id: UInt16, host: String, port: UInt16,
                     onClose: @escaping () -> Void) -> ShadowQUICUDPTransport? {
        guard let control = open(conn, association: true),
              let dataStream = open(conn, association: false) else { return nil }
        let transport = ShadowQUICUDPTransport(
            conn: conn, control: control, dataStream: dataStream, id: id,
            host: host, port: port, onClose: onClose)
        guard transport.writeControl(host: host, port: port) else {
            control.cancel()
            dataStream.cancel()
            return nil
        }
        var header = Data()
        header.append(UInt8(id >> 8))
        header.append(UInt8(id & 0xFF))
        if let error = syncSend(dataStream, header) {
            SDPDialerLog.log("shadowquic udp id 头写入失败: \(error)")
            control.cancel()
            dataStream.cancel()
            return nil
        }
        return transport
    }

    private static func open(_ conn: ShadowQUICConnection,
                             association: Bool) -> SwiftQUICStream? {
        let sem = DispatchSemaphore(value: 0)
        let box = SQBox<(SwiftQUICStream?, Error?)>((nil, nil))
        let completion: (SwiftQUICStream?, Error?) -> Void = { stream, error in
            box.set((stream, error))
            sem.signal()
        }
        if association {
            conn.openAssociation(completion: completion)
        } else {
            conn.openUniStream(completion: completion)
        }
        guard sem.wait(timeout: .now() + 20) == .success else {
            SDPDialerLog.log("shadowquic udp 打开\(association ? "控制流" : "单向流")超时")
            return nil
        }
        let (stream, error) = box.get
        if let error {
            SDPDialerLog.log("shadowquic udp 打开流失败: \(error.localizedDescription)")
        }
        return stream
    }

    private static func syncSend(_ stream: SwiftQUICStream, _ data: Data,
                                 timeout: TimeInterval = 15) -> Error? {
        let sem = DispatchSemaphore(value: 0)
        let box = SQBox<Error?>(nil)
        stream.send(data) { error in
            box.set(error)
            sem.signal()
        }
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            return DialerError.transport("shadowquic udp 发送超时")
        }
        return box.get
    }

    private func writeControl(host: String, port: UInt16) -> Bool {
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return false
        }
        var frame = Data(address)
        frame.append(UInt8(id >> 8))
        frame.append(UInt8(id & 0xFF))
        if let error = ShadowQUICUDPTransport.syncSend(control, frame) {
            SDPDialerLog.log("shadowquic udp 控制帧写入失败: \(error)")
            return false
        }
        return true
    }

    // MARK: UDPFlowTransport

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if host != targetHost || port != targetPort {
            return DialerError.badConfig("shadowquic UDP 目标与关联不一致")
        }
        guard payload.count <= 65535 else {
            return DialerError.badConfig("shadowquic UDP 载荷过大（\(payload.count)B）")
        }
        if isClosed { return nil }
        var frame = Data()
        frame.append(UInt8((payload.count >> 8) & 0xFF))
        frame.append(UInt8(payload.count & 0xFF))
        frame.append(payload)
        sendLock.lock()
        defer { sendLock.unlock() }
        if let error = ShadowQUICUDPTransport.syncSend(dataStream, frame, timeout: 10) {
            fail(error)
            return error
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        state.lock()
        while replies.isEmpty && !closed {
            state.wait()
        }
        if replies.isEmpty {
            state.unlock()
            return nil
        }
        let payload = replies.removeFirst()
        state.unlock()
        return (payload, "\(targetHost):\(targetPort)")
    }

    func close() {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        closed = true
        let stream = incoming
        incoming = nil
        state.broadcast()
        state.unlock()
        stream?.cancel()
        control.cancel()
        dataStream.cancel()
        onClose()
    }

    // MARK: 下行

    /// 服务端为某个目标新开的单向流；首 2 字节 id 已由拨号器读掉。
    func attachIncoming(_ stream: SwiftQUICStream) {
        state.lock()
        if closed || incoming != nil {
            state.unlock()
            stream.cancel()
            return
        }
        incoming = stream
        state.unlock()
        readQueue.async { [weak self] in
            self?.readLoop(stream)
        }
    }

    private func readLoop(_ stream: SwiftQUICStream) {
        while true {
            guard let lengthBytes = readExactly(stream, 2) else { break }
            let length = Int(lengthBytes[lengthBytes.startIndex]) << 8
                | Int(lengthBytes[lengthBytes.startIndex + 1])
            guard let payload = readExactly(stream, length) else { break }
            state.lock()
            if closed {
                state.unlock()
                return
            }
            replies.append(payload)
            state.broadcast()
            state.unlock()
        }
        // 下行流结束/失败：唤醒阻塞在 receive() 上的 UDPFlow，让它收尾。
        close()
    }

    private func readExactly(_ stream: SwiftQUICStream, _ n: Int) -> Data? {
        guard n > 0 else { return Data() }
        var out = Data()
        while out.count < n {
            let sem = DispatchSemaphore(value: 0)
            let box = SQBox<(Data?, Bool, Error?)>((nil, false, nil))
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

    private var isClosed: Bool {
        state.lock(); defer { state.unlock() }
        return closed
    }

    private func fail(_ error: Error) {
        SDPDialerLog.log("shadowquic udp 失败: \(error)")
        close()
    }

}

/// 自检/回调里跨线程传值用的最小盒子。
private final class SQBox<T>: @unchecked Sendable {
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
