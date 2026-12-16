import CryptoKit
import Foundation
import Network

/// Shadowsocks 经典 AEAD 的 UDP（SIP004）：
/// 每个包 = [salt][AEAD(ATYP+ADDR+PORT+payload)]，nonce 固定 12 字节 0。
final class ShadowsocksUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let zeroNonce = Data(repeating: 0, count: 12)
    private static let maxQueuedReplies = 1024

    private let connection: ManagedNWConnection
    private let queue: DispatchQueue
    private let method: ShadowsocksMethod
    private let masterKey: Data
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var repliesHead = 0
    private var closed = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }

    init(server: String, port: UInt16, password: String,
         method: ShadowsocksMethod, queue: DispatchQueue) {
        self.method = method
        self.masterKey = ShadowsocksStream.masterKey(password: password,
                                                     keyLength: method.keyLength)
        self.queue = queue
        let params = NWParameters.udp
        ProxyTransport.applyDefaultPhysicalInterface(to: params, host: server)
        self.connection = ManagedNWConnection(
            host: NWEndpoint.Host(server),
            port: NWEndpoint.Port(rawValue: port)!,
            using: params)
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled:
                self?.close()
            default:
                break
            }
        }
        connection.start(queue: queue)
        readNext()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return DialerError.badConfig("ss UDP 目标地址过长")
        }
        let salt = SSRandom.bytes(method.keyLength)
        let subkey = ShadowsocksStream.subkey(master: masterKey, salt: salt,
                                              length: method.keyLength)
        var plain = Data(capacity: address.count + payload.count)
        plain.append(contentsOf: address)
        plain.append(payload)
        do {
            let sealed = try method.cipher.seal(key: subkey, nonce: Self.zeroNonce, plaintext: plain)
            var packet = Data(capacity: salt.count + sealed.count)
            packet.append(salt)
            packet.append(sealed)
            connection.send(content: packet, completion: .contentProcessed { [weak self] error in
                if error != nil { self?.close() }
            })
            return nil
        } catch {
            return error
        }
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let reply = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return reply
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
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.unlock()
        connection.close()
        semaphore.signal()
        if let q, let h {
            q.async { h(nil) }
        }
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func readNext() {
        if isClosed { return }
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if error != nil {
                self.close()
                return
            }
            if let data, let reply = self.decrypt(data) {
                var shouldSignal = false
                var pushTarget: (DispatchQueue, @Sendable ((payload: Data, address: String)?) -> Void)?
                self.lock.lock()
                if !self.closed {
                    if let q = self.pushQueue, let h = self.pushHandler {
                        pushTarget = (q, h)
                    } else {
                        if self.replies.count - self.repliesHead >= Self.maxQueuedReplies {
                            self.repliesHead += 1
                        } else {
                            shouldSignal = true
                        }
                        self.replies.append((reply.payload, reply.address))
                        if self.repliesHead >= 64 && self.repliesHead * 2 >= self.replies.count {
                            self.replies.removeFirst(self.repliesHead)
                            self.repliesHead = 0
                        }
                    }
                }
                self.lock.unlock()
                if let (q, h) = pushTarget {
                    q.async { h((reply.payload, reply.address)) }
                } else if shouldSignal {
                    self.semaphore.signal()
                }
            }
            self.readNext()
        }
    }

    private func decrypt(_ packet: Data) -> (payload: Data, address: String)? {
        let saltLength = method.keyLength
        guard packet.count > saltLength else { return nil }
        let b = packet.startIndex
        let salt = Data(packet[b..<(b + saltLength)])
        let sealed = Data(packet[(b + saltLength)..<packet.endIndex])
        let subkey = ShadowsocksStream.subkey(master: masterKey, salt: salt,
                                              length: method.keyLength)
        guard let plain = try? method.cipher.open(key: subkey, nonce: Self.zeroNonce,
                                                  sealed: sealed),
              let parsed = SOCKS5Address.decode(plain) else { return nil }
        let address = parsed.host.contains(":") ? "[\(parsed.host)]:\(parsed.port)"
                                                : "\(parsed.host):\(parsed.port)"
        return (parsed.payload, address)
    }
}

// MARK: - UOT（UDP-over-TCP，sing-box）

/// sing-box UOT 的帧格式（与服务端 `uot.Conn` 对齐）：
///
///     v2 首帧： isConnect(1) + SOCKS5 目标地址（ATYP 0x01/0x03/0x04）
///     数据帧：  UOT 地址（0x00 IPv4 / 0x01 IPv6 / 0x02 FQDN）+ u16 长度 + 载荷
///
/// v1（legacy magic）没有首帧，连接建立后直接发数据帧。
/// 地址的两种 family byte 不是同一套编码：首帧用 SOCKS5 ATYP（与
/// `SOCKS5Address` 一致），数据帧用 UOT 自己的 0x00/0x01/0x02，不能混用。
///
/// 本实现固定 `isConnect = false`：每条数据帧都带目标地址。上层每个
/// 5-tuple 一条 UOT 关联，但底层仍允许多目标复用，回包地址也能原样报出。
enum ShadowsocksUOT {
    static func magicHost(version: Int) -> String? {
        switch version {
        case 1: return "sp.udp-over-tcp.arpa"
        case 2: return "sp.v2.udp-over-tcp.arpa"
        default: return nil
        }
    }

    /// v2 首帧：isConnect = 0，后面跟 SOCKS5 编码的初始目标（服务端只用它
    /// 记日志/路由元数据，数据帧自己带地址）。
    static func encodeRequest(host: String, port: UInt16) -> Data? {
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return nil
        }
        var out = Data(capacity: 1 + address.count)
        out.append(0)
        out.append(contentsOf: address)
        return out
    }

    /// 数据帧的目标地址：0x00 IPv4 / 0x01 IPv6 / 0x02 FQDN + u16 端口。
    static func encodeAddress(host: String, port: UInt16) -> Data? {
        var v4 = in_addr()
        var v6 = in6_addr()
        var out: Data
        if inet_pton(AF_INET, host, &v4) == 1 {
            out = Data(capacity: 7)
            out.append(0x00)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
        } else if inet_pton(AF_INET6, host, &v6) == 1 {
            out = Data(capacity: 19)
            out.append(0x01)
            withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
        } else {
            let name = host.utf8
            let count = name.count
            guard count > 0, count <= 255 else { return nil }
            out = Data(capacity: 4 + count)
            out.append(0x02)
            out.append(UInt8(count))
            out.append(contentsOf: name)
        }
        out.append(UInt8((port >> 8) & 0xff))
        out.append(UInt8(port & 0xff))
        return out
    }

    /// 零拷贝游标解包：从 `buffer` 的 `offset` 位置解一个回包帧，成功时推进 `offset`。
    static func decodePacket(_ buffer: Data, offset: inout Int) throws -> (payload: Data, address: String)? {
        let total = buffer.count
        guard offset < total else { return nil }
        let base = buffer.startIndex
        var pos = offset
        let family = buffer[base + pos]
        pos += 1
        let host: String
        switch family {
        case 0x00:
            guard pos + 4 <= total else { return nil }
            let b = base + pos
            host = "\(buffer[b]).\(buffer[b + 1]).\(buffer[b + 2]).\(buffer[b + 3])"
            pos += 4
        case 0x01:
            guard pos + 16 <= total else { return nil }
            var addr = in6_addr()
            let bytePos = pos
            buffer.withUnsafeBytes { raw in
                guard let ptr = raw.baseAddress else { return }
                _ = withUnsafeMutableBytes(of: &addr) { dst in
                    memcpy(dst.baseAddress!, ptr.advanced(by: bytePos), 16)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buf)
            pos += 16
        case 0x02:
            guard pos < total else { return nil }
            let length = Int(buffer[base + pos])
            pos += 1
            guard pos + length <= total else { return nil }
            host = String(decoding: buffer[(base + pos)..<(base + pos + length)], as: UTF8.self)
            pos += length
        default:
            throw DialerError.transport("ss UOT 回包地址类型非法：\(family)")
        }
        guard pos + 4 <= total else { return nil }
        let port = UInt16(buffer[base + pos]) << 8 | UInt16(buffer[base + pos + 1])
        pos += 2
        let length = Int(buffer[base + pos]) << 8 | Int(buffer[base + pos + 1])
        pos += 2
        guard pos + length <= total else { return nil }
        let payload = Data(buffer[(base + pos)..<(base + pos + length)])
        offset = pos + length
        let address = host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]:\(port)" : "\(host):\(port)"
        return (payload, address)
    }

    /// 从读缓冲里解一个回包帧。返回 nil 表示数据还不够（等下一次读）；
    /// 帧结构非法时抛错，不能把错误数据当边界继续解析。
    static func decodePacket(_ buffer: inout Data) throws -> (payload: Data, address: String)? {
        var offset = 0
        guard let pkt = try decodePacket(buffer, offset: &offset) else { return nil }
        if offset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
        } else {
            buffer.removeFirst(offset)
        }
        return pkt
    }
}

/// 一条 UOT 关联：SS 加密的 TCP 流承载 UDP 数据报，按 `UDPFlowTransport`
/// 的阻塞收发接口暴露。每个 UDP 5-tuple 由上层建一条，生命周期跟着 flow。
final class ShadowsocksUOTTransport: UDPFlowTransport, @unchecked Sendable {
    private static let maxQueuedReplies = 1024

    private let stream: ProxyStream
    private let version: Int
    private let initialHost: String
    private let initialPort: UInt16
    private let lock = NSLock()
    /// 串行化「request 首帧 + 数据帧」的组装与 stream.send：ProxyStream 要求
    /// send 串行调用，并发包同时写会把帧序打乱。
    private let sendLock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(payload: Data, address: String)] = []
    private var repliesHead = 0
    private var buffer = Data()
    private var bufferOffset = 0
    private var requestSent = false
    private var closed = false
    private var failure: Error?
    private var reading = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }

    init(stream: ProxyStream, version: Int,
         initialHost: String, initialPort: UInt16) {
        self.stream = stream
        self.version = version
        self.initialHost = initialHost
        self.initialPort = initialPort
        stream.onFailure = { [weak self] error in self?.fail(error) }
        startReading()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard payload.count <= 65535 else {
            return DialerError.badConfig("ss UOT 数据报超过 65535 字节")
        }
        guard let address = ShadowsocksUOT.encodeAddress(host: host, port: port) else {
            return DialerError.badConfig("ss UOT 目标地址过长")
        }
        lock.lock()
        if closed {
            let error = failure ?? DialerError.transport("ss UOT 关联已关闭")
            lock.unlock()
            return error
        }
        lock.unlock()

        sendLock.lock()
        defer { sendLock.unlock() }
        var reqPrefix: Data?
        if version >= 2 && !requestSent {
            guard let request = ShadowsocksUOT.encodeRequest(host: initialHost,
                                                             port: initialPort) else {
                return DialerError.badConfig("ss UOT 初始目标地址无效")
            }
            requestSent = true
            reqPrefix = request
        }
        var frame = Data(capacity: (reqPrefix?.count ?? 0) + address.count + 2 + payload.count)
        if let reqPrefix { frame.append(reqPrefix) }
        frame.append(address)
        frame.append(UInt8((payload.count >> 8) & 0xff))
        frame.append(UInt8(payload.count & 0xff))
        frame.append(payload)
        stream.send(frame) { [weak self] error in
            guard let error else { return }
            self?.fail(DialerError.transport("ss UOT 发送失败：\(error.localizedDescription)"))
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let reply = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return reply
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
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.unlock()
        stream.cancel()
        semaphore.signal()
        if let q, let h {
            q.async { h(nil) }
        }
    }

    private func startReading() {
        lock.lock()
        if closed || reading { lock.unlock(); return }
        reading = true
        lock.unlock()
        readNext()
    }

    private func readNext() {
        stream.receive(maximumLength: 262_144) { [weak self] data, done, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                var signals = 0
                var pushed: [(payload: Data, address: String)] = []
                var pushTarget: (DispatchQueue, @Sendable ((payload: Data, address: String)?) -> Void)?
                self.lock.lock()
                if self.bufferOffset == self.buffer.count {
                    self.buffer = data
                    self.bufferOffset = 0
                } else {
                    self.buffer.append(data)
                }
                do {
                    while let packet = try ShadowsocksUOT.decodePacket(self.buffer, offset: &self.bufferOffset) {
                        if !self.closed {
                            if let q = self.pushQueue, let h = self.pushHandler {
                                pushTarget = (q, h)
                                pushed.append(packet)
                            } else {
                                if self.replies.count - self.repliesHead >= Self.maxQueuedReplies {
                                    self.repliesHead += 1
                                } else {
                                    signals += 1
                                }
                                self.replies.append(packet)
                            }
                        }
                    }
                    if self.repliesHead >= 64 && self.repliesHead * 2 >= self.replies.count {
                        self.replies.removeFirst(self.repliesHead)
                        self.repliesHead = 0
                    }
                } catch {
                    self.lock.unlock()
                    self.fail(error)
                    return
                }
                if self.bufferOffset == self.buffer.count {
                    self.buffer.removeAll(keepingCapacity: true)
                    self.bufferOffset = 0
                } else if self.bufferOffset >= 65536 && self.bufferOffset * 2 >= self.buffer.count {
                    self.buffer.removeFirst(self.bufferOffset)
                    self.bufferOffset = 0
                }
                self.lock.unlock()
                if let (q, h) = pushTarget, !pushed.isEmpty {
                    q.async {
                        for pkt in pushed { h(pkt) }
                    }
                } else {
                    for _ in 0..<signals {
                        self.semaphore.signal()
                    }
                }
            }
            if let error {
                self.fail(DialerError.transport(
                    "ss UOT 接收失败：\(error.localizedDescription)"))
                return
            }
            if done {
                self.fail(DialerError.transport("ss UOT 连接被服务端关闭"))
                return
            }
            self.readNext()
        }
    }

    private func fail(_ error: Error) {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        if failure == nil { failure = error }
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.unlock()
        stream.cancel()
        semaphore.signal()
        if let q, let h {
            q.async { h(nil) }
        }
    }
}
