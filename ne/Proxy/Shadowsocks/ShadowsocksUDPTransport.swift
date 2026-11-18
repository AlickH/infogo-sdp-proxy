import CryptoKit
import Foundation
import Network

/// Shadowsocks 经典 AEAD 的 UDP（SIP004）：
/// 每个包 = [salt][AEAD(ATYP+ADDR+PORT+payload)]，nonce 固定 12 字节 0。
final class ShadowsocksUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let method: ShadowsocksMethod
    private let masterKey: Data
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var closed = false

    init(server: String, port: UInt16, password: String,
         method: ShadowsocksMethod, queue: DispatchQueue) {
        self.method = method
        self.masterKey = ShadowsocksStream.masterKey(password: password,
                                                     keyLength: method.keyLength)
        self.queue = queue
        self.connection = NWConnection(
            host: NWEndpoint.Host(server),
            port: NWEndpoint.Port(rawValue: port)!,
            using: .udp)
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
        let nonce = Data(repeating: 0, count: 12)
        var plain = Data(address)
        plain.append(payload)
        do {
            let sealed = try method.cipher.seal(key: subkey, nonce: nonce, plaintext: plain)
            var packet = salt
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
        guard !replies.isEmpty else { return nil }
        return replies.removeFirst()
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        connection.cancel()
        semaphore.signal()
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
                self.lock.lock()
                self.replies.append((reply.payload, reply.address))
                self.lock.unlock()
                self.semaphore.signal()
            }
            self.readNext()
        }
    }

    private func decrypt(_ packet: Data) -> (payload: Data, address: String)? {
        let saltLength = method.keyLength
        guard packet.count > saltLength else { return nil }
        let salt = packet.prefix(saltLength)
        let sealed = packet.dropFirst(saltLength)
        let subkey = ShadowsocksStream.subkey(master: masterKey, salt: Data(salt),
                                              length: method.keyLength)
        let nonce = Data(repeating: 0, count: 12)
        guard let plain = try? method.cipher.open(key: subkey, nonce: nonce,
                                                  sealed: Data(sealed)),
              let parsed = SOCKS5Address.decode(plain) else { return nil }
        let address = parsed.host.contains(":") ? "[\\(parsed.host)]:\\(parsed.port)"
                                                : "\\(parsed.host):\\(parsed.port)"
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
        var out = Data([0])
        out.append(contentsOf: address)
        return out
    }

    /// 数据帧的目标地址：0x00 IPv4 / 0x01 IPv6 / 0x02 FQDN + u16 端口。
    static func encodeAddress(host: String, port: UInt16) -> Data? {
        var out = Data()
        if let v4 = IPv4Address(host) {
            out.append(0x00)
            out.append(contentsOf: v4.rawValue)
        } else if let v6 = IPv6Address(host) {
            out.append(0x01)
            out.append(contentsOf: v6.rawValue)
        } else {
            let name = Array(host.utf8)
            guard !name.isEmpty, name.count <= 255 else { return nil }
            out.append(0x02)
            out.append(UInt8(name.count))
            out.append(contentsOf: name)
        }
        out.append(UInt8((port >> 8) & 0xff))
        out.append(UInt8(port & 0xff))
        return out
    }

    /// 从读缓冲里解一个回包帧。返回 nil 表示数据还不够（等下一次读）；
    /// 帧结构非法时抛错，不能把错误数据当边界继续解析。
    static func decodePacket(_ buffer: inout Data) throws -> (payload: Data, address: String)? {
        let bytes = [UInt8](buffer)
        guard !bytes.isEmpty else { return nil }
        var offset = 0
        let family = bytes[offset]; offset += 1
        let host: String
        switch family {
        case 0x00:
            guard offset + 4 <= bytes.count else { return nil }
            host = "\(bytes[offset]).\(bytes[offset + 1]).\(bytes[offset + 2]).\(bytes[offset + 3])"
            offset += 4
        case 0x01:
            guard offset + 16 <= bytes.count else { return nil }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { dst in
                for i in 0..<16 { dst[i] = bytes[offset + i] }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buf)
            offset += 16
        case 0x02:
            guard offset < bytes.count else { return nil }
            let length = Int(bytes[offset]); offset += 1
            guard offset + length <= bytes.count else { return nil }
            host = String(decoding: bytes[offset..<(offset + length)], as: UTF8.self)
            offset += length
        default:
            throw DialerError.transport("ss UOT 回包地址类型非法：\(family)")
        }
        guard offset + 2 <= bytes.count else { return nil }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        offset += 2
        guard offset + 2 <= bytes.count else { return nil }
        let length = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
        offset += 2
        guard offset + length <= bytes.count else { return nil }
        let payload = Data(bytes[offset..<(offset + length)])
        buffer = Data(bytes[(offset + length)...])
        let address = host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]:\(port)" : "\(host):\(port)"
        return (payload, address)
    }
}

/// 一条 UOT 关联：SS 加密的 TCP 流承载 UDP 数据报，按 `UDPFlowTransport`
/// 的阻塞收发接口暴露。每个 UDP 5-tuple 由上层建一条，生命周期跟着 flow。
final class ShadowsocksUOTTransport: UDPFlowTransport, @unchecked Sendable {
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
    private var buffer = Data()
    private var requestSent = false
    private var closed = false
    private var failure: Error?
    private var reading = false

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
        var frame = Data()
        if version >= 2 && !requestSent {
            guard let request = ShadowsocksUOT.encodeRequest(host: initialHost,
                                                             port: initialPort) else {
                return DialerError.badConfig("ss UOT 初始目标地址无效")
            }
            requestSent = true
            frame.append(request)
        }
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
        guard !replies.isEmpty else { return nil }
        return replies.removeFirst()
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }

    private func startReading() {
        lock.lock()
        if closed || reading { lock.unlock(); return }
        reading = true
        lock.unlock()
        readNext()
    }

    private func readNext() {
        stream.receive(maximumLength: 65535) { [weak self] data, done, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lock.lock()
                self.buffer.append(data)
                do {
                    while let packet = try ShadowsocksUOT.decodePacket(&self.buffer) {
                        self.replies.append(packet)
                        self.semaphore.signal()
                    }
                } catch {
                    self.lock.unlock()
                    self.fail(error)
                    return
                }
                self.lock.unlock()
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
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }
}
