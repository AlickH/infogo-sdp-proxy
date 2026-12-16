import CryptoKit
import Foundation
import Network

/// Shadowsocks 2022（SIP022）的 UDP：
/// [AES-ECB(sessionID|packetID)][AEAD(主头 + 载荷)]
/// 会话子密钥 = BLAKE3 derive_key(PSK + sessionID)，nonce = 明文 separate header[4..16]。
final class Shadowsocks2022UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let context = "shadowsocks 2022 session subkey"
    private static let maxQueuedReplies = 1024

    private let connection: ManagedNWConnection
    private let queue: DispatchQueue
    private let psk: Data
    private let headerCipher: AESECBCipher?
    private let method: Shadowsocks2022Method
    private let sessionID: Data
    private let sendSubkey: SymmetricKey
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var repliesHead = 0
    private var closed = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }
    private var packetID: UInt64 = 0
    private var remoteSession: Data?
    private var lastRemoteSession: Data?
    private var cachedRemoteSession: Data?
    private var cachedRemoteSubkey: SymmetricKey?
    private var remoteMaxPacketID: UInt64 = 0
    private var remoteReplayWindow: UInt64 = 0
    private static let timestampTolerance: Int64 = 30
    private static let maxPaddingLength = 900

    init(server: String, port: UInt16, psk: Data,
         method: Shadowsocks2022Method, queue: DispatchQueue) {
        self.psk = psk
        self.headerCipher = AESECBCipher(key: psk)
        self.method = method
        self.queue = queue
        let sid = SSRandom.bytes(8)
        self.sessionID = sid
        self.sendSubkey = Shadowsocks2022Stream.deriveSubkey(
            psk: psk, salt: sid, length: method.keyLength)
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
            return DialerError.badConfig("ss2022 UDP 目标地址过长")
        }
        lock.lock()
        let counter = packetID
        packetID &+= 1
        lock.unlock()

        var plainHdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                       UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0, 0, 0, 0, 0, 0, 0, 0,
            UInt8((counter >> 56) & 0xff), UInt8((counter >> 48) & 0xff),
            UInt8((counter >> 40) & 0xff), UInt8((counter >> 32) & 0xff),
            UInt8((counter >> 24) & 0xff), UInt8((counter >> 16) & 0xff),
            UInt8((counter >> 8) & 0xff), UInt8(counter & 0xff)
        )
        sessionID.withUnsafeBytes { sRaw in
            if let sBase = sRaw.baseAddress {
                withUnsafeMutableBytes(of: &plainHdr) { hRaw in
                    _ = memcpy(hRaw.baseAddress!, sBase, min(8, sRaw.count))
                }
            }
        }
        var encHdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                     UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        )
        let encryptedOK: Bool = withUnsafeBytes(of: &plainHdr) { inRaw in
            withUnsafeMutableBytes(of: &encHdr) { outRaw in
                headerCipher?.encryptBlock(inRaw.baseAddress!, into: outRaw.baseAddress!) ?? false
            }
        }
        guard encryptedOK else {
            return DialerError.transport("ss2022 UDP 头加密失败")
        }
        let nonce: Data = withUnsafeBytes(of: &plainHdr) { raw in
            Data(bytes: raw.baseAddress!.advanced(by: 4), count: 12)
        }

        // SIP022：目的端口 53 且载荷 < 900B 时追加随机填充，防止 DNS 包长指纹。
        let paddingLength: Int
        if port == 53 && payload.count < Self.maxPaddingLength {
            paddingLength = Int.random(in: 1...(Self.maxPaddingLength - payload.count))
        } else {
            paddingLength = 0
        }
        var body = Data(capacity: 1 + 8 + 2 + paddingLength + address.count + payload.count)
        body.append(0x00)
        ss2022UDPAppendUInt64(&body, UInt64(Date().timeIntervalSince1970))
        body.append(UInt8((paddingLength >> 8) & 0xff))
        body.append(UInt8(paddingLength & 0xff))
        if paddingLength > 0 {
            body.append(SSRandom.bytes(paddingLength))
        }
        body.append(contentsOf: address)
        body.append(payload)
        do {
            let sealed = try method.cipher.seal(key: sendSubkey, nonce: nonce, plaintext: body)
            var packet = Data(capacity: 16 + sealed.count)
            withUnsafeBytes(of: &encHdr) { packet.append(contentsOf: $0) }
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
            if error != nil { self.close(); return }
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

    private func remoteSubkey(for serverSession: Data) -> SymmetricKey {
        lock.lock()
        if cachedRemoteSession == serverSession, let cached = cachedRemoteSubkey {
            lock.unlock()
            return cached
        }
        lock.unlock()
        let derived = Shadowsocks2022Stream.deriveSubkey(
            psk: psk, salt: serverSession, length: method.keyLength)
        lock.lock()
        cachedRemoteSession = serverSession
        cachedRemoteSubkey = derived
        lock.unlock()
        return derived
    }

    internal func decrypt(_ packet: Data) -> (payload: Data, address: String)? {
        guard packet.count > 16 else { return nil }
        var plainHdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                       UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        )
        let decryptedOK: Bool = packet.withUnsafeBytes { pRaw in
            guard let pBase = pRaw.baseAddress else { return false }
            return withUnsafeMutableBytes(of: &plainHdr) { hRaw in
                headerCipher?.decryptBlock(pBase, into: hRaw.baseAddress!) ?? false
            }
        }
        guard decryptedOK else { return nil }

        let serverSession: Data
        let nonce: Data
        var recvPacketID: UInt64 = 0
        (serverSession, nonce, recvPacketID) = withUnsafeBytes(of: &plainHdr) { raw in
            let b = raw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            var pid: UInt64 = 0
            for i in 8..<16 { pid = (pid << 8) | UInt64(b[i]) }
            return (Data(bytes: b, count: 8),
                    Data(bytes: b.advanced(by: 4), count: 12),
                    pid)
        }
        let subkey = remoteSubkey(for: serverSession)
        let sealed = packet[(packet.startIndex + 16)..<packet.endIndex]
        guard let body = try? method.cipher.open(key: subkey, nonce: nonce,
                                                 sealed: sealed),
              body.count >= 1 + 8 + 8 + 2 else { return nil }
        let bb = body.startIndex
        guard body[bb] == 0x01 else { return nil }  // server packet
        var timestamp: UInt64 = 0
        for i in 1..<9 {
            timestamp = (timestamp << 8) | UInt64(body[bb + i])
        }
        let nowU = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
        let diff = timestamp >= nowU ? (timestamp - nowU) : (nowU - timestamp)
        guard diff <= UInt64(Self.timestampTolerance) else {
            return nil
        }
        var offset = 1 + 8                    // type + timestamp
        guard body[(bb + offset)..<(bb + offset + 8)] == sessionID else { return nil }
        guard acceptPacket(session: serverSession, packetID: recvPacketID) else {
            return nil
        }
        offset += 8
        let paddingLength = Int(body[bb + offset]) << 8 | Int(body[bb + offset + 1])
        offset += 2 + paddingLength
        guard body.count >= offset,
              let parsed = SOCKS5Address.decode(Data(body[(bb + offset)..<body.endIndex])) else {
            return nil
        }
        let address = parsed.host.contains(":") ? "[\(parsed.host)]:\(parsed.port)"
                                                : "\(parsed.host):\(parsed.port)"
        return (parsed.payload, address)
    }

    private func acceptPacket(session: Data, packetID: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if remoteSession == nil {
            remoteSession = session
            remoteMaxPacketID = packetID
            remoteReplayWindow = 1
            return true
        }
        if session == remoteSession {
            if packetID > remoteMaxPacketID {
                let shift = packetID - remoteMaxPacketID
                remoteReplayWindow = shift >= 64 ? 1 : ((remoteReplayWindow << shift) | 1)
                remoteMaxPacketID = packetID
                return true
            }
            let diff = remoteMaxPacketID - packetID
            if diff >= 64 { return false }
            let mask = UInt64(1) << diff
            if (remoteReplayWindow & mask) != 0 { return false }
            remoteReplayWindow |= mask
            return true
        }
        if session == lastRemoteSession {
            return false
        }
        lastRemoteSession = remoteSession
        remoteSession = session
        remoteMaxPacketID = packetID
        remoteReplayWindow = 1
        return true
    }
}

private func ss2022UDPAppendUInt64(_ data: inout Data, _ value: UInt64) {
    for shift in stride(from: 56, through: 0, by: -8) {
        data.append(UInt8((value >> UInt64(shift)) & 0xff))
    }
}
